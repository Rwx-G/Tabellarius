//! DEKs and the working keys derived from them.

use zeroize::Zeroizing;

use crate::closed::closed_enum;
use crate::error::CryptoError;
use crate::handle::{MacKey, SealAlgorithm, SealKey};
use crate::kdf::{KEY_LEN, hkdf_sha256};
use crate::wrapped::{KeyGeneration, KeyKind};

const WORKING_KEY_SALT: &[u8] = b"tabellarius dek";

/// Separates the label from the scope in the HKDF info; no label contains
/// it, so (label, scope) maps to one info only.
const LABEL_END: u8 = 0;

/// Which DEKs a label is derived from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DekRule {
    /// Any DEK: server, account or shadow.
    AnyDek,
    /// The server DEK only (AD-9 Hierarchy).
    ServerDekOnly,
}

impl DekRule {
    pub(crate) fn allows(self, kind: KeyKind) -> bool {
        match self {
            DekRule::AnyDek => kind.is_dek(),
            DekRule::ServerDekOnly => kind == KeyKind::ServerDek,
        }
    }
}

/// Whether a label needs a scope naming the object its key serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScopeRule {
    /// A non-empty scope is required.
    Required,
    /// The scope may be empty.
    Optional,
}

/// What a label is: its HKDF info, the DEKs it is derived from and its
/// scope rule.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LabelRule {
    pub(crate) info: &'static str,
    pub(crate) dek: DekRule,
    pub(crate) scope: ScopeRule,
}

closed_enum! {
    /// Labels of the working keys used through a [`SealKey`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum SealLabel: LabelRule {
        /// Database pages (`vfs`), AES-256-GCM-SIV, from any DEK. The scope
        /// names the database, so each database has its own page key per
        /// DEK generation (spike S2), with S2's seal budget per page key.
        PageEncryption => LabelRule {
            info: "tabellarius page v1",
            dek: DekRule::AnyDek,
            scope: ScopeRule::Required,
        },
        /// Blob chunks, AES-256-GCM (AD-9 Items), from any DEK. The scope
        /// is the blob's random salt, so each blob has its own key: a chunk
        /// moved to another blob fails to open, and the chunk counter can
        /// serve as the nonce (see the blob format on the crate root).
        BlobSealing => LabelRule {
            info: "tabellarius blob sealing v1",
            dek: DekRule::AnyDek,
            scope: ScopeRule::Required,
        },
    }
}

closed_enum! {
    /// Labels of the working keys used through a [`MacKey`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum MacLabel: LabelRule {
        /// Masks the WAL frame checksums (spike S2), from any DEK; the
        /// scope names the database.
        WalFrameMask => LabelRule {
            info: "tabellarius wal frame mask v1",
            dek: DekRule::AnyDek,
            scope: ScopeRule::Required,
        },
        /// The audit log MAC, from the server DEK.
        AuditMac => LabelRule {
            info: "tabellarius audit mac v1",
            dek: DekRule::ServerDekOnly,
            scope: ScopeRule::Optional,
        },
        /// Server-side token hashes, from the server DEK.
        ServerTokenKey => LabelRule {
            info: "tabellarius server token v1",
            dek: DekRule::ServerDekOnly,
            scope: ScopeRule::Optional,
        },
        /// Server-side URL keys, from the server DEK.
        ServerUrlKey => LabelRule {
            info: "tabellarius server url v1",
            dek: DekRule::ServerDekOnly,
            scope: ScopeRule::Optional,
        },
        /// Pseudonyms in the logs, from the server DEK; the scope names the
        /// day, so the key rotates daily.
        DailyLogPseudonym => LabelRule {
            info: "tabellarius daily log pseudonym v1",
            dek: DekRule::ServerDekOnly,
            scope: ScopeRule::Required,
        },
        /// Pseudonyms in the audit log, from the server DEK.
        AuditPseudonym => LabelRule {
            info: "tabellarius audit pseudonym v1",
            dek: DekRule::ServerDekOnly,
            scope: ScopeRule::Optional,
        },
        /// Hashes of the Activation links, from the server DEK (AD-12); the
        /// scope names the type of principal a link is for, so the hash of
        /// a link for one type matches no link for another.
        ActivationLink => LabelRule {
            info: "tabellarius activation link v1",
            dek: DekRule::ServerDekOnly,
            scope: ScopeRule::Required,
        },
        /// Hashes of the App passwords, from the server DEK (AD-12); the
        /// scope names the account, so the hash of one matches nothing for
        /// another account.
        AppPassword => LabelRule {
            info: "tabellarius app password v1",
            dek: DekRule::ServerDekOnly,
            scope: ScopeRule::Required,
        },
        /// Hashes of the secrets of Sending identities, from the server DEK
        /// (AD-12); the scope names the identity, so the hash of one matches
        /// nothing for another.
        SendingCredential => LabelRule {
            info: "tabellarius sending credential v1",
            dek: DekRule::ServerDekOnly,
            scope: ScopeRule::Required,
        },
        /// The names of the greylist for clients, senders and recipients, from
        /// the server DEK.
        Greylist => LabelRule {
            info: "tabellarius greylist v1",
            dek: DekRule::ServerDekOnly,
            scope: ScopeRule::Optional,
        },
        /// The tokens of the return paths, from the server DEK; the scope is
        /// the version of the key, two bytes big-endian, so a token of one
        /// version is refused under another.
        BounceToken => LabelRule {
            info: "tabellarius bounce token v1",
            dek: DekRule::ServerDekOnly,
            scope: ScopeRule::Required,
        },
    }
}

closed_enum! {
    /// The secrets looked up by a keyed hash under the server DEK (AD-9
    /// Keyed lookups), each with the label of its keys. It is a type of its
    /// own so that no key of another use can be asked for in its place.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum CredentialLabel: MacLabel {
        /// The tokens the server hands out.
        ServerToken => MacLabel::ServerTokenKey,
        /// The Activation links.
        ActivationLink => MacLabel::ActivationLink,
        /// The App passwords.
        AppPassword => MacLabel::AppPassword,
        /// The secrets of Sending identities.
        SendingCredential => MacLabel::SendingCredential,
    }
}

impl CredentialLabel {
    /// The label its keys are derived with.
    pub const fn mac_label(self) -> MacLabel {
        self.value()
    }
}

impl SealLabel {
    /// The AEAD algorithm of the keys under this label.
    pub const fn algorithm(self) -> SealAlgorithm {
        match self {
            SealLabel::PageEncryption => SealAlgorithm::Aes256GcmSiv,
            SealLabel::BlobSealing => SealAlgorithm::Aes256Gcm,
        }
    }
}

/// An unwrapped DEK: the root of its working keys. It exposes no bytes,
/// cannot be formatted or cloned, and zeroizes its key on drop.
///
/// ```
/// fn takes_a_dek(_dek: &tabellarius_crypto::Dek) {}
/// ```
///
/// Formatting it does not compile:
///
/// ```compile_fail
/// fn show(dek: &tabellarius_crypto::Dek) -> String {
///     format!("{dek:?}")
/// }
/// ```
///
/// Reading its bytes does not compile:
///
/// ```compile_fail
/// fn bytes(dek: &tabellarius_crypto::Dek) -> &[u8] {
///     dek.as_ref()
/// }
/// ```
///
/// ```compile_fail
/// fn bytes(dek: &tabellarius_crypto::Dek) -> &[u8] {
///     &dek[..]
/// }
/// ```
///
/// Copying it does not compile:
///
/// ```compile_fail
/// fn copy(dek: &tabellarius_crypto::Dek) -> tabellarius_crypto::Dek {
///     dek.clone()
/// }
/// ```
pub struct Dek {
    kind: KeyKind,
    generation: KeyGeneration,
    key: Box<Zeroizing<[u8; KEY_LEN]>>,
}

impl Dek {
    pub(crate) fn new(
        kind: KeyKind,
        generation: KeyGeneration,
        key: Box<Zeroizing<[u8; KEY_LEN]>>,
    ) -> Self {
        Self {
            kind,
            generation,
            key,
        }
    }

    /// The kind of this DEK.
    pub fn kind(&self) -> KeyKind {
        self.kind
    }

    /// The generation of this DEK.
    pub fn generation(&self) -> KeyGeneration {
        self.generation
    }

    /// The AEAD working key of `label` within `scope`. The same DEK, label
    /// and scope always give the same key. A label asked of a DEK kind it
    /// does not belong to, or without the scope it requires, is refused.
    pub fn seal_key(&self, label: SealLabel, scope: &[u8]) -> Result<SealKey, CryptoError> {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        self.derive(label.value(), scope, &mut bytes)?;
        SealKey::new(label.algorithm(), &bytes)
    }

    /// The MAC working key of `label` within `scope`, under the same rules
    /// as [`Dek::seal_key`].
    pub fn mac_key(&self, label: MacLabel, scope: &[u8]) -> Result<MacKey, CryptoError> {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        self.derive(label.value(), scope, &mut bytes)?;
        Ok(MacKey::new(&bytes))
    }

    /// Derives the working key of `rule` within `scope` into `output`, a
    /// zeroizing buffer the caller owns.
    pub(crate) fn derive(
        &self,
        rule: LabelRule,
        scope: &[u8],
        output: &mut [u8; KEY_LEN],
    ) -> Result<(), CryptoError> {
        if !rule.dek.allows(self.kind) {
            return Err(CryptoError::LabelNotForKind {
                label: rule.info,
                kind: self.kind,
            });
        }
        if rule.scope == ScopeRule::Required && scope.is_empty() {
            return Err(CryptoError::ScopeRequired { label: rule.info });
        }
        hkdf_sha256(
            WORKING_KEY_SALT,
            &self.key,
            &[rule.info.as_bytes(), &[LABEL_END], scope],
            output,
        )?;
        Ok(())
    }
}
