//! The keys of one database: a page key and a WAL frame mask key per live
//! DEK generation, both derived through `crypto` handles from the DEK and
//! the database scope, and the page cipher built on them.

use std::collections::{BTreeMap, BTreeSet};

use tabellarius_crypto::{Dek, KeyGeneration, MacKey, MacLabel, NoncePool, PageKey, SealCeiling};

use crate::error::{PageFailure, VfsError};
use crate::layout::{
    self, CHECKSUM_LEN, FORMAT_V1, FRAME_HEADER_LEN, FileRole, Frame, FrameHeader, Page, Trailer,
};
use crate::torn_tail::OpenFailure;

/// The working keys of one DEK generation for one database.
struct GenerationKeys {
    page: PageKey,
    frame_mask: MacKey,
}

/// The live generations of one database, the generation WAL frames are
/// sealed under, and the generations retired from it. Pages written to
/// the database file (by checkpoints) are sealed under the newest live
/// generation, so a checkpoint, and with it a switch, still succeeds when
/// the current generation's page key reached its seal ceiling.
pub(crate) struct KeySet {
    scope: Vec<u8>,
    ceiling: SealCeiling,
    live: BTreeMap<KeyGeneration, GenerationKeys>,
    retired: BTreeSet<KeyGeneration>,
    current: KeyGeneration,
    /// Set by [`KeySet::request_switch`]: WAL frames move to the newest
    /// generation when SQLite next starts a WAL.
    switch_pending: bool,
}

impl KeySet {
    /// The key set of the database named by `scope`, with the keys of
    /// `first` as its only (and current) generation.
    pub(crate) fn new(
        scope: &str,
        ceiling: SealCeiling,
        first: &Dek,
        seals_made: u64,
    ) -> Result<Self, VfsError> {
        let mut keys = Self {
            scope: scope.as_bytes().to_vec(),
            ceiling,
            live: BTreeMap::new(),
            retired: BTreeSet::new(),
            current: first.generation(),
            switch_pending: false,
        };
        keys.add(first, seals_made)?;
        Ok(keys)
    }

    /// Adds the keys of `dek`'s generation, which then opens pages and
    /// seals database pages; it seals WAL frames once a switch makes it
    /// current.
    pub(crate) fn add(&mut self, dek: &Dek, seals_made: u64) -> Result<(), VfsError> {
        let generation = dek.generation();
        if self.live.contains_key(&generation) {
            return Err(VfsError::GenerationAlreadyLive(generation));
        }
        if self.retired.contains(&generation) {
            return Err(VfsError::GenerationRetired(generation));
        }
        let keys = GenerationKeys {
            page: dek.page_key(&self.scope, self.ceiling, seals_made)?,
            frame_mask: dek.mac_key(MacLabel::WalFrameMask, &self.scope)?,
        };
        self.live.insert(generation, keys);
        Ok(())
    }

    /// Makes the newest live generation current at once. Only for a
    /// database no connection uses yet.
    pub(crate) fn switch_to_newest(&mut self) {
        self.current = self.newest();
        self.switch_pending = false;
    }

    /// Asks for WAL frames to move to the newest generation when SQLite
    /// next starts a WAL ([`KeySet::apply_pending_switch`]).
    pub(crate) fn request_switch(&mut self) {
        self.switch_pending = self.current != self.newest();
    }

    /// Applies a requested switch. The caller is starting a WAL: it writes
    /// a WAL header or truncates the WAL to nothing, while SQLite holds the
    /// WAL write lock, so no frame of the WAL is live.
    pub(crate) fn apply_pending_switch(&mut self) {
        if self.switch_pending {
            self.switch_to_newest();
        }
    }

    /// Records a generation retired before this database was opened.
    pub(crate) fn mark_retired(&mut self, generation: KeyGeneration) -> Result<(), VfsError> {
        if self.live.contains_key(&generation) {
            return Err(VfsError::GenerationLiveAndRetired(generation));
        }
        self.retired.insert(generation);
        Ok(())
    }

    /// Drops the keys of `generation`; pages that name it fail with
    /// [`OpenFailure::RetiredGeneration`] from now on.
    pub(crate) fn retire(&mut self, generation: KeyGeneration) -> Result<(), VfsError> {
        if generation == self.newest() {
            return Err(VfsError::RetiringNewestGeneration(generation));
        }
        if generation == self.current {
            return Err(VfsError::RetiringCurrentGeneration(generation));
        }
        if self.live.remove(&generation).is_none() {
            return Err(VfsError::GenerationNotLive(generation));
        }
        self.retired.insert(generation);
        Ok(())
    }

    /// The generation WAL frames are sealed under.
    pub(crate) fn current(&self) -> KeyGeneration {
        self.current
    }

    /// The generation database pages are sealed under.
    pub(crate) fn newest(&self) -> KeyGeneration {
        match self.live.keys().next_back() {
            Some(&newest) => newest,
            None => unreachable!("a key set always holds its current generation"),
        }
    }

    pub(crate) fn is_live(&self, generation: KeyGeneration) -> bool {
        self.live.contains_key(&generation)
    }

    /// Seals made so far under each live generation's page key.
    pub(crate) fn seal_counts(&self) -> impl Iterator<Item = (KeyGeneration, u64)> + '_ {
        self.live
            .iter()
            .map(|(&generation, keys)| (generation, keys.page.seals()))
    }

    fn keys(&self, generation: KeyGeneration) -> Result<&GenerationKeys, OpenFailure> {
        self.live.get(&generation).ok_or_else(|| {
            if self.retired.contains(&generation) {
                OpenFailure::RetiredGeneration(generation.get())
            } else {
                OpenFailure::UnknownGeneration(generation.get())
            }
        })
    }

    fn checksum_mask(
        keys: &GenerationKeys,
        frame_offset: u64,
        header: &FrameHeader,
    ) -> [u8; CHECKSUM_LEN] {
        let tag = keys.frame_mask.sign(&header.mask_input(frame_offset));
        let mut mask = [0u8; CHECKSUM_LEN];
        mask.copy_from_slice(&tag[..CHECKSUM_LEN]);
        mask
    }

    /// Seals `page` in place, a WAL page under the current generation and
    /// a database page under the newest: its payload becomes ciphertext
    /// and its reserved bytes receive the seal. A WAL page binds its
    /// plaintext frame header too.
    pub(crate) fn seal_page(
        &self,
        nonces: &mut NoncePool,
        role: FileRole,
        offset: u64,
        frame_header: Option<&FrameHeader>,
        page: &mut Page,
    ) -> Result<(), PageFailure> {
        let generation = match role {
            FileRole::Wal => self.current,
            FileRole::Database => self.newest(),
        };
        let keys = self
            .keys(generation)
            .map_err(|failure| PageFailure::of_open(failure, role, offset))?;
        let associated_data =
            layout::associated_data(FORMAT_V1, generation, role, offset, frame_header);
        let seal = keys
            .page
            .seal(nonces, associated_data.as_ref(), layout::payload_mut(page))
            .map_err(|error| match error {
                tabellarius_crypto::CryptoError::SealCeilingReached { ceiling } => {
                    PageFailure::SealCeilingReached {
                        generation: generation.get(),
                        ceiling,
                    }
                }
                _ => PageFailure::SealFailed { role },
            })?;
        layout::write_trailer(page, generation, &seal.nonce, &seal.tag);
        Ok(())
    }

    /// Opens `page` in place under the generation it names. On success the
    /// payload is plaintext and the reserved bytes are zero; on failure the
    /// whole page is zeroed, so no unauthenticated byte is ever returned.
    pub(crate) fn open_page(
        &self,
        role: FileRole,
        offset: u64,
        frame_header: Option<&FrameHeader>,
        page: &mut Page,
    ) -> Result<(), OpenFailure> {
        let result = self.open_page_in_place(role, offset, frame_header, page);
        if result.is_err() {
            page.fill(0);
        }
        result
    }

    fn open_page_in_place(
        &self,
        role: FileRole,
        offset: u64,
        frame_header: Option<&FrameHeader>,
        page: &mut Page,
    ) -> Result<(), OpenFailure> {
        let Trailer::Sealed {
            format,
            generation,
            nonce,
            tag,
        } = layout::read_trailer(page)
        else {
            return Err(OpenFailure::Unwritten);
        };
        if format != FORMAT_V1 {
            return Err(OpenFailure::UnknownFormat(format));
        }
        let keys = self.keys(generation)?;
        let associated_data =
            layout::associated_data(format, generation, role, offset, frame_header);
        keys.page
            .open(
                &nonce,
                associated_data.as_ref(),
                &tag,
                layout::payload_mut(page),
            )
            .map_err(|_| OpenFailure::Authentication)?;
        layout::clear_trailer(page);
        Ok(())
    }

    /// Opens a WAL frame read from disk at `frame_offset`: unmasks its
    /// header's checksums with the frame mask key of the generation its
    /// page names, then opens the page with that header bound. On success
    /// the frame holds SQLite's header and page; on failure it is zeroed.
    pub(crate) fn open_frame(
        &self,
        frame_offset: u64,
        frame: &mut Frame,
    ) -> Result<(), OpenFailure> {
        let (header_bytes, page) = layout::split_frame(frame);
        let result = match layout::read_trailer(page) {
            Trailer::Unwritten => Err(OpenFailure::Unwritten),
            Trailer::Sealed { format, .. } if format != FORMAT_V1 => {
                Err(OpenFailure::UnknownFormat(format))
            }
            Trailer::Sealed { generation, .. } => self.keys(generation).and_then(|keys| {
                let mut header = FrameHeader(*header_bytes);
                header.apply_mask(&Self::checksum_mask(keys, frame_offset, &header));
                *header_bytes = header.0;
                self.open_page_in_place(
                    FileRole::Wal,
                    frame_offset + FRAME_HEADER_LEN as u64,
                    Some(&header),
                    page,
                )
            }),
        };
        if result.is_err() {
            frame.fill(0);
        }
        result
    }

    /// Seals a WAL frame in place under the current generation: the page is
    /// sealed with the plaintext header bound, then the header's checksums
    /// are masked.
    pub(crate) fn seal_frame(
        &self,
        nonces: &mut NoncePool,
        frame_offset: u64,
        frame: &mut Frame,
    ) -> Result<(), PageFailure> {
        let page_offset = frame_offset + FRAME_HEADER_LEN as u64;
        let keys = self
            .keys(self.current)
            .map_err(|failure| PageFailure::of_open(failure, FileRole::Wal, page_offset))?;
        let (header_bytes, page) = layout::split_frame(frame);
        let mut header = FrameHeader(*header_bytes);
        self.seal_page(nonces, FileRole::Wal, page_offset, Some(&header), page)?;
        header.apply_mask(&Self::checksum_mask(keys, frame_offset, &header));
        *header_bytes = header.0;
        Ok(())
    }
}
