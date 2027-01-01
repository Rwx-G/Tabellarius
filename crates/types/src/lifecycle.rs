//! The lifecycle of stored data (AD-17, NFR-23): every table, file kind and
//! log stream declares what personal data it holds, how long it keeps it,
//! what deletes it and, for tables and log streams, its class. These are
//! closed descriptions: a registration picks one value of each, and a new
//! kind of answer is a change to this module, reviewed as such.
//!
//! The registrations themselves live with the data's owner (the `store`
//! crate registers its own tables and the file kinds of the data
//! directory; each owning crate registers its tables next to its op
//! family); `store` assembles and checks them.

use std::fmt;
use std::time::Duration;

use crate::limits::{SECURITY_EVENTS_IP_PSEUDONYMIZED_AFTER, SECURITY_EVENTS_RETENTION};

/// What personal data an entry holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PersonalData {
    /// None: keys of no one, versions, counters, positions.
    None,
    /// Who someone is: account ids, addresses, names.
    Identity,
    /// Secrets and keys bound to someone: credentials, verifiers, wrapped
    /// keys of an account.
    Credentials,
    /// What users write and receive: message bodies, attachments, events,
    /// contacts, notes.
    Content,
    /// About content: headers, flags, sizes, delivery records.
    Metadata,
    /// What someone did and from where: sign-ins, visits, IP addresses,
    /// security events.
    Activity,
    /// Several of the above at once: an op log, a database file, a sample
    /// of mail, holding what the entries written into it hold.
    Mixed,
}

impl PersonalData {
    /// Every category.
    pub const ALL: [PersonalData; 7] = [
        PersonalData::None,
        PersonalData::Identity,
        PersonalData::Credentials,
        PersonalData::Content,
        PersonalData::Metadata,
        PersonalData::Activity,
        PersonalData::Mixed,
    ];
}

/// An event that ends a retention.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleEvent {
    /// Shadow mode ends: its sample goes with it.
    ShadowModeEnds,
    /// The op log is truncated (AD-5 Retention): below the older of the
    /// latest verified backup and the lowest durable consumer watermark.
    OpLogTruncated,
    /// The inbound SMTP transaction ends: its message is durable in a
    /// store, or refused.
    InboundTransactionEnds,
    /// The last row referencing a blob is removed, and the blob
    /// collection's grace period passes, unless its owner deletes it at once
    /// (AD-8).
    LastReferenceRemoved,
    /// `server.keys` is replaced again, which removes a temporary file a
    /// stopped replacement left.
    ServerKeysReplaced,
    /// A cross-store flow is completed, or settled by an operator, and
    /// [`INTENT_RETENTION`](crate::limits::INTENT_RETENTION) passes
    /// (AD-27): an intent that never completes is kept until then.
    IntentSettled,
    /// The condition an alert is about ends, and
    /// [`ALERT_RETENTION`](crate::limits::ALERT_RETENTION) passes (AD-32).
    AlertCleared,
    /// An Operator gives the setting another value.
    SettingChanged,
    /// An Administrator deletes the Alias.
    AliasDeleted,
    /// An App password is revoked.
    AppPasswordRevoked,
    /// An Administrator deletes the Sending identity.
    SendingIdentityDeleted,
    /// An entry of a Suppression list ends: its period passes, which the
    /// Operator sets
    /// ([`SUPPRESSION_LIST_RETENTION`](crate::limits::SUPPRESSION_LIST_RETENTION)
    /// by default), an Administrator removes it, or its identity is deleted.
    SuppressionEnded,
    /// The last List mail an identity sent to a recipient is older than
    /// [`SENDING_RECIPIENT_RETENTION`](crate::limits::SENDING_RECIPIENT_RETENTION),
    /// or the identity is deleted.
    SendingRecipientForgotten,
    /// A credential of a Sending identity is revoked, by itself or with the
    /// identity.
    SendingCredentialRevoked,
    /// The last account of an inbound record has its outcome, and
    /// [`INBOUND_RECORD_RETENTION`](crate::limits::INBOUND_RECORD_RETENTION)
    /// passes (AD-8). The envelope and the body go at once.
    InboundRecordClosed,
    /// The last recipient of a message that leaves ended, and the retention of
    /// the Delivery history passes, which the Operator sets
    /// ([`DELIVERY_HISTORY_RETENTION`](crate::limits::DELIVERY_HISTORY_RETENTION)
    /// by default). The envelope and the body go at once. For a recipient that was
    /// refused with no message, that retention passes since the refusal.
    OutboundMessageClosed,
    /// The index of the account is merged after its message is destroyed:
    /// [`SEARCH_MERGE_AFTER`](crate::limits::SEARCH_MERGE_AFTER) and
    /// [`SEARCH_UPKEEP_INTERVAL`](crate::limits::SEARCH_UPKEEP_INTERVAL) at
    /// most. A search does not find the message meanwhile.
    SearchIndexMerged,
}

/// How long an entry keeps what it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Retention {
    /// Until the user deletes it.
    UntilUserDeletes,
    /// While the account it belongs to exists.
    WhileAccountExists,
    /// A fixed duration from when it was written; the NFR-23 defaults are
    /// constants of [`crate::limits`].
    Fixed(Duration),
    /// Until it is used or it expires, whichever comes first.
    UntilUsedOrExpired,
    /// Until an event.
    UntilEvent(LifecycleEvent),
    /// In two stages from when it was written: identifying details (an IP
    /// address) are pseudonymized after `pseudonymize_after`, and the
    /// record is deleted after `delete_after`, the later of the two.
    Staged {
        /// When identifying details are pseudonymized.
        pseudonymize_after: Duration,
        /// When the record is deleted.
        delete_after: Duration,
    },
    /// As long as what is written into it: a database file or its WAL
    /// keeps each row for the retention of the row's own table.
    FollowsContents,
    /// It holds no personal data, so no retention applies.
    NotApplicable,
}

impl Retention {
    /// The NFR-23 retention of authentication and security events.
    pub const SECURITY_EVENTS: Retention = Retention::Staged {
        pseudonymize_after: SECURITY_EVENTS_IP_PSEUDONYMIZED_AFTER,
        delete_after: SECURITY_EVENTS_RETENTION,
    };
}

/// What deletes an entry's data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeletionHook {
    /// Destroying the account it belongs to (FR-61).
    AccountDestruction,
    /// The op of the owning family that removes it.
    OwningOp,
    /// A retention prune: for an op-logged table, an op carrying an
    /// absolute cutoff the caller computed (AD-17).
    RetentionPrune,
    /// Its builder rebuilding it from op-logged state.
    BuilderRebuild,
    /// Blob collection: once no row references it and the grace period
    /// passed (AD-8).
    BlobCollection,
    /// A sweep at startup, which removes what a stopped process left.
    StartupSweep,
    /// What deletes its contents: a database file or its WAL is rewritten
    /// as the rows' own hooks delete them (a checkpoint, a page reuse).
    FollowsContents,
    /// Nothing: it holds no personal data, or it is lost by design (an
    /// ephemeral key, a restart). It is a hook of its own, never listed
    /// with another.
    None,
}

/// The class of a table or log stream (AD-17).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleClass {
    /// Changed only by ops (AD-5); rebuilt by replay.
    OpLogged,
    /// Rebuilt from op-logged state by a versioned builder; never an op.
    Derived,
    /// Durable, group-committed at most every second, outside the op log
    /// and replay, pruned by retention, never referenced by op-logged rows.
    Journal,
    /// Durable and written in the transaction of the ops it accompanies,
    /// never logged: op logs, intents, consumer watermarks, schema
    /// versions.
    Bookkeeping,
    /// May be lost at restart or replay.
    Ephemeral,
    /// `server.keys` only: durable, replaced atomically, outside the op log
    /// and replay, copied outside the seal into every backup set.
    KeyFile,
}

impl fmt::Display for LifecycleClass {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            LifecycleClass::OpLogged => "op-logged",
            LifecycleClass::Derived => "derived",
            LifecycleClass::Journal => "journal",
            LifecycleClass::Bookkeeping => "bookkeeping",
            LifecycleClass::Ephemeral => "ephemeral",
            LifecycleClass::KeyFile => "key file",
        })
    }
}

/// The personal data, retention and deletion hooks of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lifecycle {
    /// What it holds.
    pub personal_data: PersonalData,
    /// How long it keeps it.
    pub retention: Retention,
    /// The hooks that delete it, at least one.
    pub deletion: &'static [DeletionHook],
}

/// Why a [`Lifecycle`] does not hold together.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LifecycleProblem {
    /// No deletion hook: [`DeletionHook::None`] says so explicitly.
    #[error("it names no deletion hook")]
    NoDeletionHook,
    /// [`DeletionHook::None`] listed with another hook.
    #[error("it lists no deletion beside another deletion hook")]
    NoneBesideAnotherHook,
    /// One hook listed twice.
    #[error("it lists deletion hook {0:?} twice")]
    HookListedTwice(DeletionHook),
    /// Personal data with no retention.
    #[error("it holds {0:?} personal data with no retention")]
    PersonalDataWithoutRetention(PersonalData),
    /// Personal data that nothing deletes.
    #[error("it holds {0:?} personal data that nothing deletes")]
    PersonalDataNeverDeleted(PersonalData),
    /// A staged retention deleting before it pseudonymizes.
    #[error("its staged retention deletes before it pseudonymizes")]
    StagesOutOfOrder,
}

impl Lifecycle {
    /// An entry holding no personal data: nothing to retain or delete.
    pub const NO_PERSONAL_DATA: Lifecycle = Lifecycle {
        personal_data: PersonalData::None,
        retention: Retention::NotApplicable,
        deletion: &[DeletionHook::None],
    };

    /// The first rule this lifecycle breaks: personal data needs a
    /// retention and a hook that deletes it, the hooks are listed once
    /// each with [`DeletionHook::None`] only alone, and a staged retention
    /// pseudonymizes before it deletes.
    pub fn problem(&self) -> Option<LifecycleProblem> {
        if self.deletion.is_empty() {
            return Some(LifecycleProblem::NoDeletionHook);
        }
        if self.deletion.len() > 1 && self.deletion.contains(&DeletionHook::None) {
            return Some(LifecycleProblem::NoneBesideAnotherHook);
        }
        if let Some((_, &twice)) = self
            .deletion
            .iter()
            .enumerate()
            .find(|(index, hook)| self.deletion[..*index].contains(hook))
        {
            return Some(LifecycleProblem::HookListedTwice(twice));
        }
        if let Retention::Staged {
            pseudonymize_after,
            delete_after,
        } = self.retention
            && pseudonymize_after >= delete_after
        {
            return Some(LifecycleProblem::StagesOutOfOrder);
        }
        if self.personal_data == PersonalData::None {
            return None;
        }
        if self.retention == Retention::NotApplicable {
            return Some(LifecycleProblem::PersonalDataWithoutRetention(
                self.personal_data,
            ));
        }
        if self.deletion == [DeletionHook::None] {
            return Some(LifecycleProblem::PersonalDataNeverDeleted(
                self.personal_data,
            ));
        }
        None
    }
}

/// What bounds the op log residue of a deleted entity (AD-17, AD-26).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResidueBound {
    /// The op log is truncated at the next verified backup.
    OpLogTruncationAtNextVerifiedBackup,
    /// Backups holding the log expire with backup retention.
    BackupRetention,
}

impl ResidueBound {
    /// Every bound a residue statement must name.
    pub const REQUIRED: [ResidueBound; 2] = [
        ResidueBound::OpLogTruncationAtNextVerifiedBackup,
        ResidueBound::BackupRetention,
    ];
}

impl fmt::Display for ResidueBound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            ResidueBound::OpLogTruncationAtNextVerifiedBackup => {
                "op log truncation at the next verified backup"
            }
            ResidueBound::BackupRetention => "backup retention",
        })
    }
}

/// The residue an entity leaves in the op log once it is deleted: the ops
/// that named it (an Activation link's issuing op with its actor and keyed
/// hash, a destroyed account's keys) stay in the log after the rows are
/// gone. A registration stating one must name every bound of
/// [`ResidueBound::REQUIRED`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpLogResidue {
    /// What stays in the log.
    pub what: &'static str,
    /// What bounds it.
    pub bounded_by: &'static [ResidueBound],
}

impl OpLogResidue {
    /// The first required bound the statement does not name.
    pub fn missing_bound(&self) -> Option<ResidueBound> {
        ResidueBound::REQUIRED
            .into_iter()
            .find(|bound| !self.bounded_by.contains(bound))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn personal_data_needs_a_retention_and_a_deletion() {
        assert_eq!(Lifecycle::NO_PERSONAL_DATA.problem(), None);
        let held = PersonalData::ALL
            .into_iter()
            .filter(|data| *data != PersonalData::None);
        for personal_data in held {
            let kept = Lifecycle {
                personal_data,
                retention: Retention::UntilUserDeletes,
                deletion: &[DeletionHook::OwningOp],
            };
            assert_eq!(kept.problem(), None);
            assert_eq!(
                Lifecycle {
                    retention: Retention::NotApplicable,
                    ..kept
                }
                .problem(),
                Some(LifecycleProblem::PersonalDataWithoutRetention(
                    personal_data
                ))
            );
            assert_eq!(
                Lifecycle {
                    deletion: &[DeletionHook::None],
                    ..kept
                }
                .problem(),
                Some(LifecycleProblem::PersonalDataNeverDeleted(personal_data))
            );
        }
    }

    #[test]
    fn deletion_hooks_are_listed_once_and_none_stands_alone() {
        let with = |deletion| Lifecycle {
            personal_data: PersonalData::Content,
            retention: Retention::WhileAccountExists,
            deletion,
        };
        assert_eq!(with(&[]).problem(), Some(LifecycleProblem::NoDeletionHook));
        assert_eq!(
            with(&[DeletionHook::OwningOp, DeletionHook::None]).problem(),
            Some(LifecycleProblem::NoneBesideAnotherHook)
        );
        assert_eq!(
            with(&[DeletionHook::OwningOp, DeletionHook::OwningOp]).problem(),
            Some(LifecycleProblem::HookListedTwice(DeletionHook::OwningOp))
        );
        assert_eq!(
            with(&[
                DeletionHook::BlobCollection,
                DeletionHook::AccountDestruction
            ])
            .problem(),
            None
        );
    }

    #[test]
    fn security_events_are_pseudonymized_before_they_are_deleted() {
        let events = Lifecycle {
            personal_data: PersonalData::Activity,
            retention: Retention::SECURITY_EVENTS,
            deletion: &[DeletionHook::RetentionPrune],
        };
        assert_eq!(events.problem(), None);
        let Retention::Staged {
            pseudonymize_after,
            delete_after,
        } = Retention::SECURITY_EVENTS
        else {
            panic!("security events are retained in stages");
        };
        let reversed = Lifecycle {
            retention: Retention::Staged {
                pseudonymize_after: delete_after,
                delete_after: pseudonymize_after,
            },
            ..events
        };
        assert_eq!(reversed.problem(), Some(LifecycleProblem::StagesOutOfOrder));
    }

    #[test]
    fn a_residue_must_name_every_required_bound() {
        let complete = OpLogResidue {
            what: "the issuing op",
            bounded_by: &ResidueBound::REQUIRED,
        };
        assert_eq!(complete.missing_bound(), None);
        for left_out in ResidueBound::REQUIRED {
            let named: Vec<ResidueBound> = ResidueBound::REQUIRED
                .into_iter()
                .filter(|bound| *bound != left_out)
                .collect();
            let partial = OpLogResidue {
                what: "the issuing op",
                bounded_by: named.leak(),
            };
            assert_eq!(partial.missing_bound(), Some(left_out));
        }
    }
}
