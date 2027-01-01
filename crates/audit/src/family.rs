//! The ops and tables of the audit log.

use serde::{Deserialize, Deserializer, Serialize, Serializer, ser};
use tabellarius_crypto::{KeyGeneration, MacKey, MacLabel};
use tabellarius_store::{
    CodecError, DatabaseKind, KeyedHashColumns, OpFamily, Prepare, StorageEffect, Table,
    TableLifecycle, Tx, TxError, Variant, decode_payload, encode_payload,
};
use tabellarius_types::actor::Principal;
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, AliasId, AllocatedId};
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, LifecycleEvent, OpLogResidue, PersonalData,
    ResidueBound, Retention,
};
use tabellarius_types::utc::Utc;

use crate::chain::{FORMAT, Fields, GENESIS, Mac, encode_end};
use crate::end::{READ_END, StoredEnd, generation};
use crate::{Action, DkimKeyNamed, OwnedAddress, Target};

/// The entries.
pub(crate) const ENTRIES: &str = "audit_entries";
/// The one row recording the last entry.
pub(crate) const END: &str = "audit_end";
/// Which account each pseudonym stands for.
pub(crate) const PSEUDONYMS: &str = "audit_pseudonyms";

/// Which address each pseudonym of one stands for.
pub(crate) const ADDRESSES: &str = "audit_address_pseudonyms";

/// Which Alias each pseudonym of one stands for.
pub(crate) const ALIASES: &str = "audit_alias_pseudonyms";

/// The bytes of the MAC a pseudonym shows. It names an account for as long
/// as its entries are kept, so no two may ever meet.
const PSEUDONYM_BYTES: usize = 16;

/// Why an op of the audit log failed.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// A statement failed or was refused, or a key could not be derived.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// The row recording the last entry is missing, does not verify or has
    /// entries after it: the log was altered, and an entry appended now
    /// would hide where.
    #[error(
        "the end of the audit log does not verify, so nothing is added to it: run `tabellarius admin audit verify`"
    )]
    EndAltered,
    /// An entry reached `apply` without the fields its `prepare` resolves.
    #[error("the entry was not prepared")]
    NotPrepared,
    /// An entry read from a log was submitted as a new one.
    #[error("the entry was recorded already")]
    RecordedAlready,
}

/// Records one entry. It is built by [`entry`](crate::entry) and completed
/// by its `prepare`; its fields stay private, so nothing else writes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordEntry(Stage);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Stage {
    Asked { action: Action, target: Target },
    Prepared(Box<Prepared>),
}

/// What an entry writes: the payload of its op since version 3.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Prepared {
    /// The payload of version 2, whole.
    named: PreparedNamed,
    /// The pseudonyms of Aliases this entry is the first to use.
    new_aliases: Vec<AliasPseudonym>,
}

/// The payload of version 2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PreparedNamed {
    /// The payload of version 1, whole.
    entry: PreparedEntry,
    /// The pseudonyms of addresses this entry is the first to use.
    new_addresses: Vec<AddressPseudonym>,
}

impl From<PreparedEntry> for PreparedNamed {
    fn from(entry: PreparedEntry) -> Self {
        Self {
            entry,
            new_addresses: Vec::new(),
        }
    }
}

impl From<PreparedNamed> for Prepared {
    fn from(named: PreparedNamed) -> Self {
        Self {
            named,
            new_aliases: Vec::new(),
        }
    }
}

/// An entry as stored, with the other rows it writes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PreparedEntry {
    position: i64,
    generation: u32,
    at_unix_ms: i64,
    actor_kind: String,
    actor: Option<String>,
    reason: Option<String>,
    client: Option<String>,
    action: String,
    target_kind: String,
    target: String,
    old_value: Option<String>,
    new_value: Option<String>,
    weakens_security: bool,
    mac: Mac,
    /// The MAC of the row recording this entry as the last.
    end_mac: Mac,
    /// The pseudonyms this entry is the first to use.
    new_pseudonyms: Vec<Pseudonym>,
}

/// The pseudonym of an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Pseudonym {
    account: AccountId,
    pseudonym: String,
}

/// The pseudonym of an address, for the entries about an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct AddressPseudonym {
    account: AccountId,
    address: String,
    pseudonym: String,
}

/// The pseudonym of an Alias.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct AliasPseudonym {
    alias: AliasId,
    pseudonym: String,
}

/// Forgets which Alias a pseudonym stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteAliasPseudonym {
    /// The Alias.
    pub alias: AliasId,
}

/// Forgets which account a pseudonym stands for, and which addresses those
/// recorded about it do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletePseudonym {
    /// The account.
    pub account: AccountId,
}

/// The ops of [`AuditFamily`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditOp {
    /// Variant 1.
    RecordEntry(RecordEntry),
    /// Variant 2.
    DeletePseudonym(DeletePseudonym),
    /// Variant 3.
    DeleteAliasPseudonym(DeleteAliasPseudonym),
}

impl Serialize for RecordEntry {
    /// Only an entry its `prepare` completed has a payload.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.0 {
            Stage::Asked { .. } => Err(ser::Error::custom(AuditError::NotPrepared)),
            Stage::Prepared(prepared) => prepared.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for RecordEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Prepared::deserialize(deserializer).map(RecordEntry::prepared)
    }
}

impl RecordEntry {
    pub(crate) fn new(action: Action, target: Target) -> Self {
        Self(Stage::Asked { action, target })
    }

    fn prepared(prepared: Prepared) -> Self {
        Self(Stage::Prepared(Box::new(prepared)))
    }

    /// The entry with its place in the chain, its pseudonyms and its MACs.
    fn prepare(self, prepare: &Prepare<'_>) -> Result<Self, AuditError> {
        let Stage::Asked { action, target } = self.0 else {
            return Err(AuditError::RecordedAlready);
        };
        let (position, previous) = next_place(prepare)?;
        let generation = prepare.newest_server_generation()?;
        let key = prepare.server_mac_key(generation, MacLabel::AuditMac, b"")?;

        let mut names = Names {
            prepare,
            generation,
            position,
            new: Vec::new(),
            new_addresses: Vec::new(),
            new_aliases: Vec::new(),
        };
        let actor = prepare.actor();
        let (actor_kind, actor_name) = match actor.principal {
            Principal::System => ("system", None),
            Principal::Account(account) => ("account", Some(names.of(account)?)),
            Principal::LocalPeer { uid } => ("local_peer", Some(uid.to_string())),
        };
        let (target_kind, target) = match target {
            Target::Setting(key) => ("setting", key),
            Target::Account(account) => ("account", names.of(account)?),
            Target::Domain(name) => ("domain", name),
            Target::Alias(alias) => ("alias", names.of_alias(alias)?),
            Target::SpamRejectionLog => ("log", "spam_rejections".to_owned()),
            Target::SpamText(hash) => ("spam_text", hash),
            Target::ShadowSample => ("sample", "shadow".to_owned()),
            Target::Clock => ("clock", "store".to_owned()),
            Target::BounceKeys => ("keys", "bounce".to_owned()),
            Target::SendingIdentity { id, name } => ("sending_identity", format!("{id} {name}")),
            Target::DeliveryHistory(identity) => {
                let of = identity.map_or_else(|| "all".to_owned(), |id| id.to_string());
                ("delivery_history", of)
            }
            Target::DeliveryRecord(id) => ("delivery_record", id.to_string()),
        };
        let name = action.name().to_owned();
        let (old_value, new_value, weakens_security) = match action {
            Action::SettingChange {
                old,
                new,
                weakens_security,
            } => (old.filter(|_| new.is_some()), new, weakens_security),
            Action::SecretSet | Action::SecretRemove | Action::DomainCreate => (None, None, false),
            Action::DomainRemove { host_names } => {
                let host_names = (!host_names.is_empty()).then(|| host_names.join(", "));
                (host_names, None, false)
            }
            Action::DomainHostNameAdd { host_name } => (None, Some(host_name), false),
            Action::DomainHostNameRemove { host_name } => (Some(host_name), None, false),
            Action::DomainPostmasterSet { old, new } | Action::DomainCatchAllSet { old, new } => {
                let old = old.map(|account| names.of(account)).transpose()?;
                (old, Some(names.of(new)?), false)
            }
            Action::DomainCatchAllClear { old } => (Some(names.of(old)?), None, false),
            Action::AccountCreate
            | Action::AccountSuspend
            | Action::AccountResume
            | Action::AccountDelete
            | Action::AccountUndelete
            | Action::AccountActivationLinkIssue
            | Action::AccountPasswordSet
            | Action::AccountPasswordRevoke
            | Action::SpamVerdictRead
            | Action::SpamRejectionLogRead
            | Action::SpamTextAdd
            | Action::SpamTextRemove
            | Action::ShadowEnd
            | Action::ShadowLabelingOpen
            | Action::SendingIdentitySuspend
            | Action::SendingIdentityResume
            | Action::SendingSuppressionListRead
            | Action::DeliveryHistorySearch
            | Action::DeliveryRecordRead => (None, None, false),
            Action::ShadowSampleRead { messages } => {
                (None, Some(format!("up to {messages} messages")), false)
            }
            Action::ClockReset {
                recorded_unix_ms,
                clock_unix_ms,
            } => {
                let [old, new] = [recorded_unix_ms, clock_unix_ms].map(|at| Utc(at).to_string());
                (Some(old), Some(new), false)
            }
            Action::SpamLearningForget { only_obvious } => {
                let what = if only_obvious {
                    "obvious"
                } else {
                    "everything"
                };
                (Some(what.to_owned()), None, false)
            }
            Action::AccountAppPasswordCreate { app_password } => {
                (None, Some(app_password.to_string()), false)
            }
            Action::AccountAppPasswordRevoke { app_password } => {
                (Some(app_password.to_string()), None, false)
            }
            Action::AccountRename { old, new } => {
                let old = names.of_address(old)?;
                (Some(old), Some(names.of_address(new)?), false)
            }
            Action::AccountQuotaSet { old, new } => (Some(quota(old)), Some(quota(new)), false),
            Action::AccountSendAsGrant { send_as } => {
                (None, Some(names.of_address(send_as)?), false)
            }
            Action::AccountSendAsRevoke { send_as } => {
                (Some(names.of_address(send_as)?), None, false)
            }
            Action::DomainMtaStsMode {
                old,
                new,
                weakens_security,
            } => (Some(old), Some(new), weakens_security),
            Action::AliasCreate { accounts } => (None, Some(names.of_all(&accounts)?), false),
            Action::AliasTargetAdd { account } => (None, Some(names.of(account)?), false),
            Action::AliasTargetRemove { account } => (Some(names.of(account)?), None, false),
            Action::AliasDelete { accounts } => (Some(names.of_all(&accounts)?), None, false),
            Action::SendingIdentityCreate { new } => (None, Some(new.to_string()), false),
            Action::SendingIdentityChange { old, new } => {
                let opens_to_all = old.sources > 0 && new.sources == 0;
                (Some(old.to_string()), Some(new.to_string()), opens_to_all)
            }
            Action::SendingIdentityDelete { old } => (Some(old.to_string()), None, false),
            Action::SendingCredentialCreate { credential } => {
                (None, Some(credential.to_string()), false)
            }
            Action::SendingCredentialRevoke { credential } => {
                (Some(credential.to_string()), None, false)
            }
            Action::DkimKeysCreate { keys } | Action::DkimKeysRotate { keys } => {
                (None, dkim_keys(&keys), false)
            }
            Action::DkimKeysConfirm {
                retired,
                keys,
                is_checked,
            } => {
                let unchecked = if is_checked {
                    ""
                } else {
                    ", records not checked"
                };
                let keys = dkim_keys(&keys).map(|keys| format!("{keys}{unchecked}"));
                (dkim_keys(&retired), keys, false)
            }
            Action::DkimKeysDiscard { keys } => (dkim_keys(&keys), None, false),
            Action::DkimKeyImport { key } => (None, Some(key.to_string()), false),
            Action::SendingSuppressionRemove { delivery } => {
                (Some(delivery.to_string()), None, false)
            }
            Action::BounceKeyRotate { old, new } => {
                let version = |version: u16| format!("version {version}");
                (Some(version(old)), Some(version(new)), false)
            }
        };

        let mut entry = PreparedEntry {
            position,
            generation: generation.get(),
            at_unix_ms: prepare.at_unix_ms(),
            actor_kind: actor_kind.to_owned(),
            actor: actor_name,
            reason: actor.reason.clone(),
            client: actor.client.clone(),
            action: name,
            target_kind: target_kind.to_owned(),
            target,
            old_value,
            new_value,
            weakens_security,
            mac: GENESIS,
            end_mac: GENESIS,
            new_pseudonyms: names.new,
        };
        entry.seal(&key, &previous);
        Ok(Self::prepared(Prepared {
            named: PreparedNamed {
                entry,
                new_addresses: names.new_addresses,
            },
            new_aliases: names.new_aliases,
        }))
    }
}

impl PreparedEntry {
    pub(crate) fn fields(&self) -> Fields<'_> {
        Fields {
            position: self.position,
            generation: i64::from(self.generation),
            at_unix_ms: self.at_unix_ms,
            actor_kind: self.actor_kind.as_bytes(),
            actor: self.actor.as_deref().map(str::as_bytes),
            reason: self.reason.as_deref().map(str::as_bytes),
            client: self.client.as_deref().map(str::as_bytes),
            action: self.action.as_bytes(),
            target_kind: self.target_kind.as_bytes(),
            target: self.target.as_bytes(),
            old_value: self.old_value.as_deref().map(str::as_bytes),
            new_value: self.new_value.as_deref().map(str::as_bytes),
            weakens_security: i64::from(self.weakens_security),
        }
    }

    /// Computes both MACs, `previous` being the MAC of the entry before.
    fn seal(&mut self, key: &MacKey, previous: &Mac) {
        self.mac = key.sign(&self.fields().encode(previous));
        self.end_mac = key.sign(&encode_end(
            self.position,
            i64::from(self.generation),
            &self.mac,
        ));
    }

    fn apply(&self, tx: &Tx<'_>) -> Result<(), AuditError> {
        for new in &self.new_pseudonyms {
            tx.execute(
                "INSERT INTO audit_pseudonyms (account, pseudonym) VALUES (?1, ?2)",
                (number(new.account), &new.pseudonym),
            )?;
        }
        tx.execute(
            "INSERT INTO audit_entries (position, format, key_generation, at_unix_ms,
                 actor_kind, actor, reason, client, action, target_kind, target,
                 old_value, new_value, weakens_security, mac)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            (
                self.position,
                FORMAT,
                self.generation,
                self.at_unix_ms,
                &self.actor_kind,
                &self.actor,
                &self.reason,
                &self.client,
                &self.action,
                &self.target_kind,
                &self.target,
                &self.old_value,
                &self.new_value,
                self.weakens_security,
                self.mac,
            ),
        )?;
        tx.execute(
            "INSERT INTO audit_end (id, position, key_generation, entry_mac, mac)
             VALUES (1, ?1, ?2, ?3, ?4)
             ON CONFLICT (id) DO UPDATE SET position = excluded.position,
                 key_generation = excluded.key_generation,
                 entry_mac = excluded.entry_mac, mac = excluded.mac",
            (self.position, self.generation, self.mac, self.end_mac),
        )?;
        Ok(())
    }
}

impl Prepared {
    fn apply(&self, tx: &Tx<'_>) -> Result<(), AuditError> {
        for new in &self.new_aliases {
            tx.execute(
                "INSERT INTO audit_alias_pseudonyms (alias, pseudonym) VALUES (?1, ?2)",
                (number(new.alias), &new.pseudonym),
            )?;
        }
        for new in &self.named.new_addresses {
            tx.execute(
                "INSERT INTO audit_address_pseudonyms (account, address, pseudonym)
                 VALUES (?1, ?2, ?3)",
                (number(new.account), &new.address, &new.pseudonym),
            )?;
        }
        self.named.entry.apply(tx)
    }
}

fn number(id: impl AllocatedId) -> i64 {
    id.allocated().get().cast_signed()
}

/// The DKIM keys `keys`, one after the other; none without one.
fn dkim_keys(keys: &[DkimKeyNamed]) -> Option<String> {
    let keys: Vec<String> = keys.iter().map(DkimKeyNamed::to_string).collect();
    (!keys.is_empty()).then(|| keys.join(", "))
}

/// A quota as an entry holds it.
fn quota(bytes: Option<u64>) -> String {
    bytes.map_or_else(|| "none".to_owned(), |bytes| bytes.to_string())
}

/// The position of the next entry and the MAC of the one before it, from
/// the row recording the last entry, which must verify.
fn next_place(prepare: &Prepare<'_>) -> Result<(i64, Mac), AuditError> {
    let end = prepare
        .query_optional(READ_END, [], |row| {
            Ok(StoredEnd::from_columns((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            )))
        })?
        .ok_or(AuditError::EndAltered)?;
    let key = end
        .recorded
        .as_ref()
        .and_then(|recorded| generation(recorded.generation))
        .and_then(|generation| {
            prepare
                .server_mac_key(generation, MacLabel::AuditMac, b"")
                .ok()
        });
    end.next_place(key.as_ref()).ok_or(AuditError::EndAltered)
}

/// What stands after the position in what a pseudonym of an Alias is made
/// from: an account and an Alias can have the same number. No address is it,
/// having an `@`.
const OF_ALIAS: &str = "alias";

/// Gives the accounts, the addresses and the Aliases of one entry their
/// pseudonyms.
struct Names<'p, 'a> {
    prepare: &'p Prepare<'a>,
    generation: KeyGeneration,
    position: i64,
    new: Vec<Pseudonym>,
    new_addresses: Vec<AddressPseudonym>,
    new_aliases: Vec<AliasPseudonym>,
}

impl Names<'_, '_> {
    fn of(&mut self, account: AccountId) -> Result<String, AuditError> {
        if let Some(new) = self.new.iter().find(|new| new.account == account) {
            return Ok(new.pseudonym.clone());
        }
        let known = self.prepare.query_optional(
            "SELECT pseudonym FROM audit_pseudonyms WHERE account = ?1",
            [number(account)],
            |row| row.get::<_, String>(0),
        )?;
        if let Some(pseudonym) = known {
            return Ok(pseudonym);
        }
        let pseudonym = self.made(number(account), "")?;
        self.new.push(Pseudonym {
            account,
            pseudonym: pseudonym.clone(),
        });
        Ok(pseudonym)
    }

    /// Those of `accounts`, in one value.
    fn of_all(&mut self, accounts: &[AccountId]) -> Result<String, AuditError> {
        let pseudonyms: Result<Vec<_>, _> = accounts.iter().map(|&one| self.of(one)).collect();
        Ok(pseudonyms?.join(", "))
    }

    /// An entry names one Alias at most: its target.
    fn of_alias(&mut self, alias: AliasId) -> Result<String, AuditError> {
        let known = self.prepare.query_optional(
            "SELECT pseudonym FROM audit_alias_pseudonyms WHERE alias = ?1",
            [number(alias)],
            |row| row.get::<_, String>(0),
        )?;
        if let Some(pseudonym) = known {
            return Ok(pseudonym);
        }
        let pseudonym = self.made(number(alias), OF_ALIAS)?;
        self.new_aliases.push(AliasPseudonym {
            alias,
            pseudonym: pseudonym.clone(),
        });
        Ok(pseudonym)
    }

    fn of_address(&mut self, named: OwnedAddress) -> Result<String, AuditError> {
        let OwnedAddress { account, address } = named;
        let address = address.to_string();
        let mut new = self.new_addresses.iter();
        if let Some(new) = new.find(|new| new.account == account && new.address == address) {
            return Ok(new.pseudonym.clone());
        }
        let known = self.prepare.query_optional(
            "SELECT pseudonym FROM audit_address_pseudonyms WHERE account = ?1 AND address = ?2",
            (number(account), &address),
            |row| row.get::<_, String>(0),
        )?;
        if let Some(pseudonym) = known {
            return Ok(pseudonym);
        }
        let pseudonym = self.made(number(account), &address)?;
        self.new_addresses.push(AddressPseudonym {
            account,
            address,
            pseudonym: pseudonym.clone(),
        });
        Ok(pseudonym)
    }

    /// The pseudonym of what has the number `number`: an account when `kind`
    /// is empty, an address for that account when it is that address, an
    /// Alias when it is [`OF_ALIAS`].
    fn made(&self, number: i64, kind: &str) -> Result<String, AuditError> {
        let key = self
            .prepare
            .server_mac_key(self.generation, MacLabel::AuditPseudonym, b"")?;
        let mut named = number.to_be_bytes().to_vec();
        named.extend_from_slice(&self.position.to_be_bytes());
        named.extend_from_slice(kind.as_bytes());
        Ok(key.sign(&named)[..PSEUDONYM_BYTES]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }
}

/// The op family of the audit log.
pub struct AuditFamily;

impl OpFamily for AuditFamily {
    const ID: FamilyId = FamilyId::AUDIT;
    const VARIANTS: &'static [Variant] = &[
        Variant {
            number: 1,
            name: "RecordEntry",
            version: 3,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 2,
            name: "DeletePseudonym",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::DoesNotGrow,
            derived: &[],
        },
        Variant {
            number: 3,
            name: "DeleteAliasPseudonym",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::DoesNotGrow,
            derived: &[],
        },
    ];
    const TABLES: &'static [Table] = &[
        Table {
            name: ENTRIES,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE audit_entries (
                         position INTEGER PRIMARY KEY CHECK (position > 0),
                         format INTEGER NOT NULL,
                         key_generation INTEGER NOT NULL,
                         at_unix_ms INTEGER NOT NULL,
                         actor_kind TEXT NOT NULL,
                         actor TEXT,
                         reason TEXT,
                         client TEXT,
                         action TEXT NOT NULL,
                         target_kind TEXT NOT NULL,
                         target TEXT NOT NULL,
                         old_value TEXT,
                         new_value TEXT,
                         weakens_security INTEGER NOT NULL,
                         mac BLOB NOT NULL
                     ) STRICT;
                     CREATE INDEX audit_entries_key_generation
                         ON audit_entries (key_generation);",
            keyed_hash: Some(KeyedHashColumns {
                generation: "key_generation",
                expires_at: None,
            }),
        },
        Table {
            name: END,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE audit_end (
                         id INTEGER PRIMARY KEY CHECK (id = 1),
                         position INTEGER NOT NULL,
                         key_generation INTEGER NOT NULL,
                         entry_mac BLOB NOT NULL,
                         mac BLOB NOT NULL
                     ) STRICT;",
            keyed_hash: Some(KeyedHashColumns {
                generation: "key_generation",
                expires_at: None,
            }),
        },
        Table {
            name: PSEUDONYMS,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE audit_pseudonyms (
                         account INTEGER PRIMARY KEY,
                         pseudonym TEXT NOT NULL UNIQUE
                     ) STRICT;",
            // Read back, never looked up by hash: no generation is needed
            // once a pseudonym is stored.
            keyed_hash: None,
        },
        Table {
            name: ADDRESSES,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE audit_address_pseudonyms (
                         account INTEGER NOT NULL,
                         address TEXT NOT NULL,
                         pseudonym TEXT NOT NULL UNIQUE,
                         PRIMARY KEY (account, address)
                     ) STRICT, WITHOUT ROWID;",
            keyed_hash: None,
        },
        Table {
            name: ALIASES,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE audit_alias_pseudonyms (
                         alias INTEGER PRIMARY KEY,
                         pseudonym TEXT NOT NULL UNIQUE
                     ) STRICT;",
            keyed_hash: None,
        },
    ];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        TableLifecycle {
            table: ENTRIES,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle {
                personal_data: PersonalData::Activity,
                retention: Retention::SECURITY_EVENTS,
                deletion: &[DeletionHook::RetentionPrune],
            },
            residue: Some(OpLogResidue {
                what: "the ops that recorded pruned entries, with what the entries held, the pseudonym of each account they were the first to name beside its id, and the actor of the batch, an account by its id",
                bounded_by: &ResidueBound::REQUIRED,
            }),
        },
        TableLifecycle {
            table: END,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle::NO_PERSONAL_DATA,
            residue: None,
        },
        TableLifecycle {
            table: PSEUDONYMS,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle {
                personal_data: PersonalData::Identity,
                retention: Retention::WhileAccountExists,
                deletion: &[DeletionHook::OwningOp, DeletionHook::AccountDestruction],
            },
            residue: Some(OpLogResidue {
                what: "the op of the entry that first named a forgotten account, with its id and its pseudonym, and the op that deleted the pseudonym, with the id",
                bounded_by: &ResidueBound::REQUIRED,
            }),
        },
        TableLifecycle {
            table: ADDRESSES,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle {
                personal_data: PersonalData::Identity,
                retention: Retention::WhileAccountExists,
                deletion: &[DeletionHook::OwningOp, DeletionHook::AccountDestruction],
            },
            residue: Some(OpLogResidue {
                what: "the ops of the entries that first named an address of a forgotten account, or one it was granted, with the address, its pseudonym and the id of the account",
                bounded_by: &ResidueBound::REQUIRED,
            }),
        },
        // The id of an Alias leads to its address while the Alias is there.
        TableLifecycle {
            table: ALIASES,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle {
                personal_data: PersonalData::Identity,
                retention: Retention::UntilEvent(LifecycleEvent::AliasDeleted),
                deletion: &[DeletionHook::OwningOp],
            },
            residue: Some(OpLogResidue {
                what: "the op of the entry that first named a deleted Alias, with its id and its pseudonym, and the op that deleted the pseudonym, with the id",
                bounded_by: &ResidueBound::REQUIRED,
            }),
        },
    ];

    type Op = AuditOp;
    type Error = AuditError;

    fn variant(op: &AuditOp) -> u16 {
        match op {
            AuditOp::RecordEntry(_) => 1,
            AuditOp::DeletePseudonym(_) => 2,
            AuditOp::DeleteAliasPseudonym(_) => 3,
        }
    }

    fn encode(op: &AuditOp) -> Result<Vec<u8>, CodecError> {
        match op {
            AuditOp::RecordEntry(payload) => encode_payload(payload),
            AuditOp::DeletePseudonym(payload) => encode_payload(payload),
            AuditOp::DeleteAliasPseudonym(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<AuditOp, CodecError> {
        let recorded =
            |named: PreparedNamed| AuditOp::RecordEntry(RecordEntry::prepared(named.into()));
        match (variant, version) {
            (1, 1) => decode_payload::<PreparedEntry>(payload).map(|entry| recorded(entry.into())),
            (1, 2) => decode_payload(payload).map(recorded),
            (1, 3) => decode_payload(payload).map(AuditOp::RecordEntry),
            (2, 1) => decode_payload(payload).map(AuditOp::DeletePseudonym),
            (3, 1) => decode_payload(payload).map(AuditOp::DeleteAliasPseudonym),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn prepare(op: AuditOp, prepare: &mut Prepare<'_>) -> Result<AuditOp, AuditError> {
        match op {
            AuditOp::RecordEntry(entry) => entry.prepare(prepare).map(AuditOp::RecordEntry),
            op @ (AuditOp::DeletePseudonym(_) | AuditOp::DeleteAliasPseudonym(_)) => Ok(op),
        }
    }

    fn apply(op: &AuditOp, tx: &Tx<'_>) -> Result<(), AuditError> {
        match op {
            AuditOp::RecordEntry(RecordEntry(Stage::Prepared(prepared))) => prepared.apply(tx),
            AuditOp::RecordEntry(RecordEntry(Stage::Asked { .. })) => Err(AuditError::NotPrepared),
            AuditOp::DeletePseudonym(DeletePseudonym { account }) => {
                tx.execute(
                    "DELETE FROM audit_pseudonyms WHERE account = ?1",
                    [number(*account)],
                )?;
                tx.execute(
                    "DELETE FROM audit_address_pseudonyms WHERE account = ?1",
                    [number(*account)],
                )?;
                Ok(())
            }
            AuditOp::DeleteAliasPseudonym(DeleteAliasPseudonym { alias }) => {
                tx.execute(
                    "DELETE FROM audit_alias_pseudonyms WHERE alias = ?1",
                    [number(*alias)],
                )?;
                Ok(())
            }
        }
    }

    fn golden_samples() -> Vec<AuditOp> {
        let account = AccountId::from_allocated(std::num::NonZeroU64::MIN);
        let alias = AliasId::from_allocated(std::num::NonZeroU64::MIN);
        let sample = Prepared {
            named: PreparedNamed {
                entry: golden_entry(account),
                new_addresses: vec![AddressPseudonym {
                    account,
                    address: "user01@example.org".to_owned(),
                    pseudonym: "ffeeddccbbaa99887766554433221100".to_owned(),
                }],
            },
            new_aliases: vec![AliasPseudonym {
                alias,
                pseudonym: "0123456789abcdef0123456789abcdef".to_owned(),
            }],
        };
        vec![
            AuditOp::RecordEntry(RecordEntry::prepared(sample)),
            AuditOp::DeletePseudonym(DeletePseudonym { account }),
            AuditOp::DeleteAliasPseudonym(DeleteAliasPseudonym { alias }),
        ]
    }
}

/// An entry with every field set, naming `account` as actor and target.
fn golden_entry(account: AccountId) -> PreparedEntry {
    let pseudonym = "00112233445566778899aabbccddeeff".to_owned();
    PreparedEntry {
        position: 2,
        generation: 1,
        at_unix_ms: 1_796_515_200_000, // 2026-12-06T00:00:00Z
        actor_kind: "account".to_owned(),
        actor: Some(pseudonym.clone()),
        reason: Some("golden fixture".to_owned()),
        client: Some("tabellarius tests".to_owned()),
        action: "setting.change".to_owned(),
        target_kind: "account".to_owned(),
        target: pseudonym.clone(),
        old_value: Some("1500ms".to_owned()),
        new_value: Some("3s".to_owned()),
        weakens_security: true,
        mac: [0x5a; 32],
        end_mac: [0xa5; 32],
        new_pseudonyms: vec![Pseudonym { account, pseudonym }],
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use tabellarius_crypto::{CredentialName, KeyKind, MasterKeys, WrappedKey};

    use super::*;

    /// The one key of known bytes a crate outside `crypto` can hold: the
    /// lookup key its fixture wraps.
    fn known_key() -> MacKey {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../crypto/tests/fixtures");
        let wrapped = std::fs::read_to_string(fixtures.join("wrapped-lookup-key-v1.hex"))
            .expect("the fixture of crypto");
        let wrapped = WrappedKey::from_bytes(&from_hex(wrapped.trim())).expect("a wrapped key");
        assert_eq!(wrapped.kind(), KeyKind::ServerLookupKey);
        let directory =
            std::env::temp_dir().join(format!("tabellarius-audit-kat-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("created");
        let name = CredentialName::default();
        let kek: String = (0..32).map(|byte| format!("{byte:02x}")).collect();
        let credential = directory.join(tabellarius_crypto::CREDENTIAL_NAME);
        std::fs::write(&credential, format!("7 {kek}\n")).expect("written");
        let keys = MasterKeys::load(Some(&directory), &name).expect("the known KEK");
        std::fs::remove_dir_all(&directory).expect("removed");
        keys.unwrap_lookup_key(&wrapped, b"wrapped lookup key fixture v1")
            .expect("unwrapped")
    }

    fn from_hex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).expect("ASCII");
                u8::from_str_radix(pair, 16).expect("hex")
            })
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// The expected values are printed by `tests/kat/kat.py`, written from
    /// the description of the format. A change here breaks every log kept.
    #[test]
    fn an_entry_has_its_known_encoding_and_macs() {
        let previous: Mac = [0x11; 32];
        let mut every_field = golden_entry(AccountId::from_allocated(std::num::NonZeroU64::MIN));
        let mut few_fields = PreparedEntry {
            position: 1,
            actor_kind: "system".to_owned(),
            actor: None,
            reason: None,
            client: None,
            old_value: None,
            new_value: None,
            weakens_security: false,
            ..every_field.clone()
        };
        let key = known_key();
        every_field.seal(&key, &previous);
        few_fields.seal(&key, &GENESIS);
        for (entry, previous, encoding, mac, end_mac) in [
            (
                &every_field,
                previous,
                KAT_EVERY.0,
                KAT_EVERY.1,
                KAT_EVERY.2,
            ),
            (&few_fields, GENESIS, KAT_FEW.0, KAT_FEW.1, KAT_FEW.2),
        ] {
            assert_eq!(hex(&entry.fields().encode(&previous)), encoding);
            assert_eq!(hex(&entry.mac), mac);
            assert_eq!(hex(&entry.end_mac), end_mac);
        }
    }

    /// Encoding, MAC and end MAC of the entry with every field.
    const KAT_EVERY: (&str, &str, &str) = (
        "746162656c6c617269757320617564697420656e7472792076310001000000201111111111111111\
         11111111111111111111111111111111111111111111111100000000000000020000000000000001\
         000001a248a67c0001000000076163636f756e740100000020303031313232333334343535363637\
         3738383939616162626363646465656666010000000e676f6c64656e206669787475726501000000\
         11746162656c6c6172697573207465737473010000000e73657474696e672e6368616e6765010000\
         00076163636f756e7401000000203030313132323333343435353636373738383939616162626363\
         6464656566660100000006313530306d73010000000233730000000000000001",
        "adc442d3ba32db92ff047a9448bf8fc29fce8f81e13cdc9dc1b586ee72acbf02",
        "475f0ce323c5e7f3e913796e6d3ad82ef334f7ef0ce7b0a8e8c5dba0d32cf99e",
    );

    /// The same of the entry without its optional fields.
    const KAT_FEW: (&str, &str, &str) = (
        "746162656c6c617269757320617564697420656e7472792076310001000000200000000000000000\
         00000000000000000000000000000000000000000000000000000000000000010000000000000001\
         000001a248a67c00010000000673797374656d000000010000000e73657474696e672e6368616e67\
         6501000000076163636f756e74010000002030303131323233333434353536363737383839396161\
         6262636364646565666600000000000000000000",
        "ee86641151fd9cd162ab7dcd80d1562d87254d5fd984576e2e90d75b5da70759",
        "953846748d81f06e1559107e9de9626760365157c40388423c67883283e12d5f",
    );

    #[test]
    fn an_entry_not_prepared_has_no_payload() {
        let asked = crate::entry(
            Action::SettingChange {
                old: None,
                new: None,
                weakens_security: false,
            },
            Target::Setting("a.key".to_owned()),
        );
        assert!(AuditFamily::encode(&asked).is_err());
    }
}
