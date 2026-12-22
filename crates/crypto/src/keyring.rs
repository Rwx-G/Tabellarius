//! Keyrings: the live DEK generations of one kind and one owner.

use std::collections::BTreeMap;

use crate::error::CryptoError;
use crate::working::Dek;
use crate::wrapped::{KeyGeneration, KeyKind};

/// The live generations of one kind of DEK for one owner (one account, or
/// the server). Sealing uses the newest generation; opening selects the
/// generation an item names. A generation is retired only by removing it
/// with [`Keyring::retire`], once no item names it any more (AD-9).
///
/// The keyring cannot check the owner, because a DEK does not record it:
/// a blob opened under another owner's keyring fails to authenticate,
/// since its key derives from another DEK.
///
/// It holds DEKs, so like them it can be neither formatted nor cloned:
///
/// ```compile_fail
/// fn show(keyring: &tabellarius_crypto::Keyring) -> String {
///     format!("{keyring:?}")
/// }
/// ```
///
/// ```compile_fail
/// fn copy(keyring: &tabellarius_crypto::Keyring) -> tabellarius_crypto::Keyring {
///     keyring.clone()
/// }
/// ```
pub struct Keyring {
    kind: KeyKind,
    deks: BTreeMap<KeyGeneration, Dek>,
}

impl Keyring {
    /// An empty keyring for DEKs of `kind`; a kind that is not a DEK is
    /// refused.
    pub fn new(kind: KeyKind) -> Result<Self, CryptoError> {
        if !kind.is_dek() {
            return Err(CryptoError::NotADek(kind));
        }
        Ok(Self {
            kind,
            deks: BTreeMap::new(),
        })
    }

    /// The kind of DEK this keyring holds.
    pub fn kind(&self) -> KeyKind {
        self.kind
    }

    /// Adds a DEK generation. A DEK of another kind, or a generation the
    /// keyring already holds, is refused.
    pub fn insert(&mut self, dek: Dek) -> Result<(), CryptoError> {
        if dek.kind() != self.kind {
            return Err(CryptoError::KeyringKind {
                keyring: self.kind,
                found: dek.kind(),
            });
        }
        if self.deks.contains_key(&dek.generation()) {
            return Err(CryptoError::GenerationAlreadyInKeyring {
                kind: self.kind,
                generation: dek.generation(),
            });
        }
        self.deks.insert(dek.generation(), dek);
        Ok(())
    }

    /// Drops a generation, which zeroizes it; items that name it no longer
    /// open. The newest generation is refused, since sealing would fall
    /// back to an older one, and so is a generation the keyring does not
    /// hold.
    pub fn retire(&mut self, generation: KeyGeneration) -> Result<(), CryptoError> {
        if self.newest_generation() == Some(generation) {
            return Err(CryptoError::RetiringNewestGeneration {
                kind: self.kind,
                generation,
            });
        }
        self.deks
            .remove(&generation)
            .map(drop)
            .ok_or(CryptoError::GenerationNotInKeyring {
                kind: self.kind,
                generation,
            })
    }

    /// Every held generation, in increasing order.
    pub fn generations(&self) -> impl Iterator<Item = KeyGeneration> + '_ {
        self.deks.keys().copied()
    }

    /// The generation new items are sealed under, if any.
    pub fn newest_generation(&self) -> Option<KeyGeneration> {
        self.deks.keys().next_back().copied()
    }

    /// The DEK of `generation`, from which a caller derives the working
    /// keys of that generation (a database's page keys, for example). A
    /// generation the keyring does not hold is refused.
    pub fn get(&self, generation: KeyGeneration) -> Result<&Dek, CryptoError> {
        self.dek(self.kind, generation)
    }

    /// The newest DEK, under which new items are sealed.
    pub(crate) fn newest(&self) -> Result<&Dek, CryptoError> {
        self.deks
            .values()
            .next_back()
            .ok_or(CryptoError::EmptyKeyring(self.kind))
    }

    /// The DEK an item names by kind and generation.
    pub(crate) fn dek(
        &self,
        kind: KeyKind,
        generation: KeyGeneration,
    ) -> Result<&Dek, CryptoError> {
        if kind != self.kind {
            return Err(CryptoError::KeyringKind {
                keyring: self.kind,
                found: kind,
            });
        }
        self.deks
            .get(&generation)
            .ok_or(CryptoError::GenerationNotInKeyring { kind, generation })
    }
}
