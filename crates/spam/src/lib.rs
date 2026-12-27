//! The spam filter (FR-27): what each layer finds in a message, the decision
//! made of it, the record that explains the decision, and the rejection log.
//!
//! [`Filter`] runs its [`Layers`] and decides. The server says which there are:
//! without any, every message scores zero.
//!
//! # Two kinds of layer
//!
//! - A [`ServerLayer`] sees a message and its envelope, before anything of it
//!   is stored. What it finds may refuse the message.
//! - An [`AccountLayer`] also sees the account a copy is for, and what the
//!   server layers found. A refusal is for every recipient of a message, so
//!   nothing one account says can cause it: the function that refuses takes
//!   no [`AccountFindings`].
//!
//! Before the account layers, a [`Protection`] says what the author of the
//! message is to the account ([`Standing`]), which they can read. The mail of
//! somebody the account knows, proved to be so, stays out of Junk whatever its
//! score. When no answer comes and it would change that, the verdict is
//! [unsure](AccountVerdict::is_unsure). [`KnownCorrespondents`] is the one of
//! the server.
//!
//! A layer waits for what it asks the network or the store. Work on the bytes
//! of the message goes through [`Compute::run`], on the blocking pool, and
//! stops when its [`Budget`] says so. Memory beside that of the message comes
//! from [`Compute::borrow`].
//!
//! # What a layer tells
//!
//! - Signals, which add to the score and explain it. A record may leave some out.
//! - [`Facts`], for the layers after it, which are never left out of a record.
//! - What decides: a refusal, Junk whatever the score, or to have the sender try
//!   again later ([`ServerReport::defer`]).
//!
//! # A layer that fails
//!
//! One that panics, is late or cannot tell is not evaluated ([`Cause`]): the
//! others count without it, and the record says so. It runs in a task of its
//! own, under [`SPAM_LAYER_TIME_MAX`](tabellarius_types::limits::SPAM_LAYER_TIME_MAX)
//! and what is left of
//! [`SPAM_EVALUATION_TIME_MAX`](tabellarius_types::limits::SPAM_EVALUATION_TIME_MAX).
//! Its own time does not go by while its work waits for a thread, and the clients
//! whose messages wait for one have their turns one after the other. Work that does
//! not stop when it is told keeps its thread: the messages that need it are late, and
//! once that lasted for
//! [`SPAM_HELD_AFTER`](tabellarius_types::limits::SPAM_HELD_AFTER) another thread takes
//! its place. That is so for
//! [`SPAM_THREADS_LOST_MAX`](tabellarius_types::limits::SPAM_THREADS_LOST_MAX) of them.
//! Then the layers that need a thread are passed over until work ends, but for those a
//! message may not be judged without ([`ServerLayer::DEFERS_WHEN_LATE`]): it is deferred.
//! [`Filter::threads`] says how it stands, for whoever starts the server again.
//!
//! # The reputation services
//!
//! [`reputation::Reputation`] knows which services are in use and asks them for the layers.
//! It gives answers, and neither points nor refusals.
//!
//! # Files and texts
//!
//! [`Files`] is the policy on attachments, with what the services know of
//! files. [`Texts`] compares the fuzzy hash of the text of a message
//! ([`TextHash`]) with the list of the server, which the ops of [`SpamFamily`]
//! change.
//!
//! # What an account learned
//!
//! [`statistics`] has the examples of an account, and what they say of a message:
//! [`statistics::AccountStatistics`] is the layer that does.
//!
//! # Shadow mode
//!
//! [`shadow`] counts the copies of the mail of another server, and keeps a sample
//! of them to be labeled.
//!
//! # Who writes
//!
//! [`Relationship`] compares the author of a message with those who wrote before, with
//! the books of the account and with the names of the server
//! ([`relationship::ServedNames`]). What a reader is to be told of it is a [`Warning`]
//! among the facts of the verdict.
//!
//! # What teaches it
//!
//! [`learning`] has the [`learning::Learner`], which reads what Users do with their
//! mail, and the layer of the votes on senders.
//!
//! # Judging changes nothing
//!
//! [`Filter::judge_message`] and [`Filter::judge_account`] only answer.
//! Refusing, storing, counting and logging are for the caller. So is what the
//! greylist remembers: its layer leaves what it found in the [`Greylisting`] of
//! the session, and whoever answers the sender has it written.

#![forbid(unsafe_code)]

/// Whether this build carries a test-only feature: the server refuses to run
/// with one.
pub const TEST_ONLY_FEATURES_ENABLED: bool = cfg!(feature = "test-addresses");

mod authentication;
mod author;
mod compute;
mod connection;
pub mod content;
mod decision;
mod facts;
mod family;
mod files;
mod filter;
mod findings;
mod greylist;
mod greylisting;
mod layer;
pub mod learning;
mod mail;
pub mod metric;
mod ordinary;
mod pictures;
mod record;
mod refusal;
mod rejections;
pub mod relationship;
pub mod reputation;
mod score;
pub mod shadow;
mod standing;
pub mod statistics;
#[cfg(test)]
mod test_support;
mod texts;
mod turns;

pub use authentication::{
    Authentication, SaidByAnother, SenderAuthentication, SenderCheck, SenderChecks,
    TrustedForwarders,
};
pub use author::{AlignedBy, Author, AuthorProof, author};
pub use compute::{Borrowed, Budget, Compute, Lender, Stopped};
pub use connection::{ClientCheck, ClientChecks, Connection};
pub use content::MessageContent;
pub use decision::{Decision, Thresholds};
pub use facts::{Alike, Facts, NotLookedAt, PictureWithoutHash, Warning};
pub use family::{
    AddSpamText, PruneSpamTexts, RejectionLogError, RemoveSpamText, SpamFamily, SpamOp,
};
pub use files::{DangerousFile, FileClass, FilePolicy, FileRule, Files, SCORED_INSTEAD};
pub use filter::{AccountVerdict, Filter, LayerFailure, LayerThreads, MessageVerdict, Refusals};
pub use findings::{
    AccountFindings, AccountReport, Cause, JudgedLayer, ServerFindings, ServerReport, Signal,
    Withheld,
};
pub use greylist::{Patience, prune_greylist};
pub use greylisting::{Greylist, Greylisting};
pub use layer::{
    Account, AccountLayer, AccountRound, InvalidLayers, Layers, Protection, ServerLayer,
    ServerRound,
};
pub use mail::{Envelope, Mail, Session};
pub use ordinary::OrdinarySigns;
pub use pictures::Pictures;
pub use record::{RecordError, VerdictRecord};
pub use refusal::{HardSignal, RefusalReason};
pub use rejections::{
    InvalidPosition, Logged, LoggedRejection, Position, Rejection, RejectionDetails, RejectionPage,
    RejectionQuery, log_rejection, prune_rejections, rejections,
};
pub use relationship::Relationship;
pub use score::Score;
pub use standing::{KnownCorrespondents, Standing};
pub use texts::{
    InvalidTextHash, ListedBy, ListedText, TextHash, Texts, listed_texts, prune_texts,
};
