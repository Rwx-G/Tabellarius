//! What a layer is, and the rounds they run in.

use std::collections::BTreeSet;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{SPAM_LAYER_NAME_MAX_BYTES, SPAM_LAYER_TIME_MAX, SPAM_LAYERS_MAX};

use crate::compute::{AllJobs, Compute, LayerJobs};
use crate::findings::{AccountFindings, AccountReport, Cause, ServerFindings, ServerReport};
use crate::mail::Mail;
use crate::standing::Standing;

/// An account a copy is judged for.
#[derive(Clone, PartialEq, Eq)]
pub struct Account {
    /// The account.
    pub id: AccountId,
    /// What stood after the `+` in the address it was reached by.
    pub tag: Option<Arc<str>>,
}

/// Without the tag, which is part of an address.
impl std::fmt::Debug for Account {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Account")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// A layer that judges a message for the whole server, before it is stored.
///
/// ```
/// use std::sync::Arc;
///
/// use tabellarius_spam::{Cause, Compute, Mail, Score, ServerFindings, ServerLayer, ServerReport};
///
/// struct NullSender;
///
/// impl ServerLayer for NullSender {
///     const NAME: &'static str = "null-sender";
///
///     async fn judge(
///         &self,
///         mail: &Arc<Mail>,
///         _earlier: &ServerFindings,
///         _compute: &Compute,
///     ) -> Result<ServerReport, Cause> {
///         let report = ServerReport::new();
///         Ok(match mail.envelope().sender {
///             None => report.signal("null-sender", Score::hundredths(50), None),
///             Some(_) => report,
///         })
///     }
/// }
/// ```
pub trait ServerLayer: Send + Sync + 'static {
    /// Its name in the records and the metrics, which never changes.
    const NAME: &'static str;

    /// How long it may take for one message, up to [`SPAM_LAYER_TIME_MAX`].
    const TIME: Duration = SPAM_LAYER_TIME_MAX;

    /// Whether a message it gives no report of is to come again, and is not judged
    /// without it, whatever the [`Cause`]: for a layer whose absence is worth something to
    /// who can cause it. A message its code fails on each time is given up by its sender
    /// in the end. Work that never ends puts off all the mail there is once it has every
    /// thread, so the server has to start again then.
    const MUST_JUDGE: bool = false;

    /// What it finds in `mail`, once the rounds before found `earlier`. It
    /// never blocks its thread: work on the bytes goes through `compute`.
    fn judge(
        &self,
        mail: &Arc<Mail>,
        earlier: &ServerFindings,
        compute: &Compute,
    ) -> impl Future<Output = Result<ServerReport, Cause>> + Send;
}

/// A layer that judges the copy of one account.
pub trait AccountLayer: Send + Sync + 'static {
    /// Its name in the records and the metrics, which never changes.
    const NAME: &'static str;

    /// How long it may take for one copy, up to [`SPAM_LAYER_TIME_MAX`].
    const TIME: Duration = SPAM_LAYER_TIME_MAX;

    /// What it finds in `mail` for `account`, once the server layers found
    /// `of_the_server` and the account layers of the rounds before `earlier`.
    /// It never blocks its thread: work on the bytes goes through `compute`.
    fn judge(
        &self,
        mail: &Arc<Mail>,
        account: &Account,
        of_the_server: &ServerFindings,
        earlier: &AccountFindings,
        compute: &Compute,
    ) -> impl Future<Output = Result<AccountReport, Cause>> + Send;
}

/// Says whose mail an account does not lose to a score.
///
/// It is asked for each copy, before a message is refused for its score unless
/// authentication says that the author is forged, and before one whose author is
/// proved is deferred. Unlike a layer, it
/// answers in the task of its caller, so that one that is dropped has let go of
/// all it held.
pub trait Protection: Send + Sync + 'static {
    /// Its name in the metrics, which never changes.
    const NAME: &'static str;

    /// What the author of `mail` is to `account`. What the server layers found
    /// says whether the author is who the message says. It never blocks its
    /// thread.
    fn standing(
        &self,
        mail: &Arc<Mail>,
        account: AccountId,
        of_the_server: &ServerFindings,
    ) -> impl Future<Output = Result<Standing, Cause>> + Send;
}

pub(crate) type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, Cause>> + Send + 'a>>;

/// What a [`ServerLayer`] is asked, whichever it is.
pub(crate) trait AnyServerLayer: Send + Sync {
    fn judge<'a>(
        &'a self,
        mail: &'a Arc<Mail>,
        earlier: &'a ServerFindings,
        compute: &'a Compute,
    ) -> Answer<'a, ServerReport>;
}

impl<L: ServerLayer> AnyServerLayer for L {
    fn judge<'a>(
        &'a self,
        mail: &'a Arc<Mail>,
        earlier: &'a ServerFindings,
        compute: &'a Compute,
    ) -> Answer<'a, ServerReport> {
        Box::pin(ServerLayer::judge(self, mail, earlier, compute))
    }
}

/// What an [`AccountLayer`] is asked, whichever it is.
pub(crate) trait AnyAccountLayer: Send + Sync {
    fn judge<'a>(
        &'a self,
        mail: &'a Arc<Mail>,
        account: &'a Account,
        of_the_server: &'a ServerFindings,
        earlier: &'a AccountFindings,
        compute: &'a Compute,
    ) -> Answer<'a, AccountReport>;
}

impl<L: AccountLayer> AnyAccountLayer for L {
    fn judge<'a>(
        &'a self,
        mail: &'a Arc<Mail>,
        account: &'a Account,
        of_the_server: &'a ServerFindings,
        earlier: &'a AccountFindings,
        compute: &'a Compute,
    ) -> Answer<'a, AccountReport> {
        Box::pin(AccountLayer::judge(
            self,
            mail,
            account,
            of_the_server,
            earlier,
            compute,
        ))
    }
}

/// What a [`Protection`] is asked, whichever it is.
pub(crate) trait AnyProtection: Send + Sync {
    fn standing<'a>(
        &'a self,
        mail: &'a Arc<Mail>,
        account: AccountId,
        of_the_server: &'a ServerFindings,
    ) -> Answer<'a, Standing>;
}

impl<P: Protection> AnyProtection for P {
    fn standing<'a>(
        &'a self,
        mail: &'a Arc<Mail>,
        account: AccountId,
        of_the_server: &'a ServerFindings,
    ) -> Answer<'a, Standing> {
        Box::pin(Protection::standing(self, mail, account, of_the_server))
    }
}

/// A layer in its round, `L` being [`AnyServerLayer`] or [`AnyAccountLayer`].
pub(crate) struct Placed<L: ?Sized> {
    pub(crate) name: &'static str,
    pub(crate) time: Duration,
    pub(crate) must_judge: bool,
    pub(crate) layer: Arc<L>,
    pub(crate) jobs: LayerJobs,
}

impl<L: ?Sized> Clone for Placed<L> {
    fn clone(&self) -> Self {
        Self {
            name: self.name,
            time: self.time,
            must_judge: self.must_judge,
            layer: Arc::clone(&self.layer),
            jobs: self.jobs.clone(),
        }
    }
}

/// The protection of a filter.
pub(crate) struct Protecting {
    pub(crate) name: &'static str,
    pub(crate) protection: Box<dyn AnyProtection>,
    /// How often its code failed.
    pub(crate) panics: AtomicU64,
}

/// What a layer is before the jobs of the filter are there.
struct Added<L: ?Sized> {
    name: &'static str,
    time: Duration,
    must_judge: bool,
    layer: Arc<L>,
}

impl<L: ?Sized> Added<L> {
    fn placed(self, jobs: &AllJobs) -> Placed<L> {
        Placed {
            name: self.name,
            time: self.time.min(SPAM_LAYER_TIME_MAX),
            must_judge: self.must_judge,
            layer: self.layer,
            jobs: jobs.of_one_layer(),
        }
    }
}

const fn fits(name: &str) -> bool {
    !name.is_empty() && name.len() <= SPAM_LAYER_NAME_MAX_BYTES
}

/// Server layers that judge a message at once.
#[derive(Default)]
pub struct ServerRound(Vec<Added<dyn AnyServerLayer>>);

impl ServerRound {
    /// None yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The same round with `layer`.
    #[must_use]
    pub fn with<L: ServerLayer>(mut self, layer: L) -> Self {
        const { assert!(fits(L::NAME), "the name of a layer is a short text") };
        self.0.push(Added {
            name: L::NAME,
            time: L::TIME,
            must_judge: L::MUST_JUDGE,
            layer: Arc::new(layer),
        });
        self
    }
}

/// Account layers that judge a copy at once.
#[derive(Default)]
pub struct AccountRound(Vec<Added<dyn AnyAccountLayer>>);

impl AccountRound {
    /// None yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The same round with `layer`.
    #[must_use]
    pub fn with<L: AccountLayer>(mut self, layer: L) -> Self {
        const { assert!(fits(L::NAME), "the name of a layer is a short text") };
        self.0.push(Added {
            name: L::NAME,
            time: L::TIME,
            must_judge: false,
            layer: Arc::new(layer),
        });
        self
    }
}

/// Why layers make no filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidLayers {
    /// A record could not name them all.
    #[error("there are {count} spam layers, and at most {SPAM_LAYERS_MAX}")]
    TooMany {
        /// How many there are.
        count: usize,
    },
    /// Two have one name: nobody could tell what either found.
    #[error("two spam layers are named {name}")]
    SameName {
        /// The name.
        name: &'static str,
    },
}

/// The layers of a filter, in ordered rounds: those of a round run at once,
/// and read what the rounds before found.
///
/// There is none until one is added, and the server says which there are: no
/// layer comes with this crate.
#[derive(Default)]
pub struct Layers {
    server: Vec<ServerRound>,
    account: Vec<AccountRound>,
    protection: Option<Protecting>,
}

/// The layers as a filter runs them.
pub(crate) struct Rounds {
    pub(crate) server: Vec<Vec<Placed<dyn AnyServerLayer>>>,
    pub(crate) account: Vec<Vec<Placed<dyn AnyAccountLayer>>>,
    pub(crate) protection: Option<Protecting>,
}

impl Layers {
    /// No layer.
    pub fn none() -> Self {
        Self::default()
    }

    /// The same, with `round` after the other rounds of server layers.
    #[must_use]
    pub fn then_server(mut self, round: ServerRound) -> Self {
        self.server.push(round);
        self
    }

    /// The same, with `round` after the other rounds of account layers.
    #[must_use]
    pub fn then_account(mut self, round: AccountRound) -> Self {
        self.account.push(round);
        self
    }

    /// The same, with `protection` in the place of any other.
    #[must_use]
    pub fn protected_by<P: Protection>(mut self, protection: P) -> Self {
        const { assert!(fits(P::NAME), "the name of a protection is a short text") };
        self.protection = Some(Protecting {
            name: P::NAME,
            protection: Box::new(protection),
            panics: AtomicU64::new(0),
        });
        self
    }

    /// The names of the layers, in the order of the rounds, those of the
    /// server first.
    pub fn names(&self) -> impl Iterator<Item = &'static str> {
        let server = self.server.iter().flat_map(|round| &round.0);
        let account = self.account.iter().flat_map(|round| &round.0);
        server
            .map(|layer| layer.name)
            .chain(account.map(|layer| layer.name))
    }

    /// In the lanes of `jobs`.
    pub(crate) fn rounds(self, jobs: &AllJobs) -> Result<Rounds, InvalidLayers> {
        let count = self.names().count();
        if count > SPAM_LAYERS_MAX {
            return Err(InvalidLayers::TooMany { count });
        }
        let mut names = BTreeSet::new();
        if let Some(name) = self.names().find(|name| !names.insert(*name)) {
            return Err(InvalidLayers::SameName { name });
        }
        let placed_server = |round: ServerRound| {
            let layers = round.0.into_iter();
            layers.map(|layer| layer.placed(jobs)).collect()
        };
        let placed_account = |round: AccountRound| {
            let layers = round.0.into_iter();
            layers.map(|layer| layer.placed(jobs)).collect()
        };
        Ok(Rounds {
            server: self.server.into_iter().map(placed_server).collect(),
            account: self.account.into_iter().map(placed_account).collect(),
            protection: self.protection,
        })
    }
}
