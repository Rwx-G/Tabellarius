//! The byte layout of sealed pages and WAL frames, format version 1 (spike
//! S2, documented on the crate root). Pure: no I/O and no cipher, so the
//! nightly tier runs these tests under Miri.

use std::fmt;
use std::ops::Range;

use tabellarius_crypto::{KEY_GENERATION_BYTES, KeyGeneration, NONCE_LEN, TAG_LEN};

/// The only page size a sealed database uses.
pub const PAGE_SIZE: usize = 4096;
/// Bytes SQLite leaves free at the end of every page for the seal.
pub const RESERVED_BYTES: usize = 32;
/// The sealed part of a page: everything before the reserved bytes.
pub const PAYLOAD_LEN: usize = PAGE_SIZE - RESERVED_BYTES;
const TAG_AT: usize = PAYLOAD_LEN;
const NONCE_AT: usize = TAG_AT + TAG_LEN;
const FORMAT_AT: usize = NONCE_AT + NONCE_LEN;
const GENERATION_AT: usize = FORMAT_AT + 1;
/// Bytes of the DEK generation in the reserved bytes, big-endian.
pub const GENERATION_LEN: usize = PAGE_SIZE - GENERATION_AT;
const _: () = assert!(GENERATION_LEN == KEY_GENERATION_BYTES);
/// The page format this build writes and reads.
pub const FORMAT_V1: u8 = 0x01;

/// The WAL file header, kept in clear.
pub const WAL_HEADER_LEN: usize = 32;
/// The header SQLite writes before each WAL frame's page.
pub const FRAME_HEADER_LEN: usize = 24;
/// A WAL frame: its header, then its page.
pub const FRAME_LEN: usize = FRAME_HEADER_LEN + PAGE_SIZE;
/// The two checksum words of a frame header, masked on disk.
pub const CHECKSUM_LEN: usize = 8;
const CHECKSUM_AT: usize = FRAME_HEADER_LEN - CHECKSUM_LEN;
const COMMIT_SIZE_AT: usize = 4;
const SALTS_AT: usize = 8;
const SALTS_LEN: usize = 8;
/// The two salts of a WAL: every frame of one WAL repeats its header's.
pub type Salts = [u8; SALTS_LEN];
/// Where the WAL file header keeps the salts every frame of that WAL
/// repeats.
const WAL_HEADER_SALTS: Range<usize> = 16..24;

/// The magic string that opens page 1 of every SQLite database.
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const PAGE_SIZE_FIELD: Range<usize> = 16..18;
const RESERVED_FIELD_AT: usize = 20;

/// One database page as SQLite reads and writes it.
pub type Page = [u8; PAGE_SIZE];
/// One WAL frame as stored: header, then page.
pub type Frame = [u8; FRAME_LEN];

/// The file a page belongs to, bound in its associated data so a sealed
/// page cannot move from one file of a database to another. Code 2 is the
/// rollback journal of spike S2, which production refuses to open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileRole {
    /// The main database file.
    Database,
    /// The write-ahead log.
    Wal,
}

impl FileRole {
    /// The role's code in the associated data.
    pub const fn code(self) -> u8 {
        match self {
            FileRole::Database => 0,
            FileRole::Wal => 1,
        }
    }
}

/// What the reserved bytes of a page say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trailer {
    /// All 32 bytes are zero: the page area was never written.
    Unwritten,
    /// A seal: format, 24-bit generation, nonce and tag.
    Sealed {
        /// The format byte.
        format: u8,
        /// The DEK generation the page was sealed under.
        generation: KeyGeneration,
        /// The nonce of the seal.
        nonce: [u8; NONCE_LEN],
        /// The tag of the seal.
        tag: [u8; TAG_LEN],
    },
}

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[..N]);
    out
}

/// Reads the reserved bytes of `page`.
pub fn read_trailer(page: &Page) -> Trailer {
    let reserved = &page[PAYLOAD_LEN..];
    if reserved.iter().all(|&byte| byte == 0) {
        return Trailer::Unwritten;
    }
    Trailer::Sealed {
        format: page[FORMAT_AT],
        generation: KeyGeneration::from_be_bytes(array(&page[GENERATION_AT..])),
        nonce: array(&page[NONCE_AT..]),
        tag: array(&page[TAG_AT..]),
    }
}

/// Writes a format-1 seal of `generation` into the reserved bytes.
pub fn write_trailer(
    page: &mut Page,
    generation: KeyGeneration,
    nonce: &[u8; NONCE_LEN],
    tag: &[u8; TAG_LEN],
) {
    page[TAG_AT..NONCE_AT].copy_from_slice(tag);
    page[NONCE_AT..FORMAT_AT].copy_from_slice(nonce);
    page[FORMAT_AT] = FORMAT_V1;
    page[GENERATION_AT..].copy_from_slice(&generation.to_be_bytes());
}

/// Zeroes the reserved bytes: what SQLite wrote there, and what its WAL
/// frame checksums were computed over.
pub fn clear_trailer(page: &mut Page) {
    page[PAYLOAD_LEN..].fill(0);
}

/// The sealed payload of a page.
pub fn payload_mut(page: &mut Page) -> &mut [u8] {
    &mut page[..PAYLOAD_LEN]
}

/// Longest associated data: format, generation, role, offset, then a WAL
/// frame header.
pub const MAX_ASSOCIATED_DATA_LEN: usize = 1 + GENERATION_LEN + 1 + 8 + FRAME_HEADER_LEN;

/// The associated data of one sealed page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssociatedData {
    bytes: [u8; MAX_ASSOCIATED_DATA_LEN],
    len: usize,
}

impl AsRef<[u8]> for AssociatedData {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Format, generation, file role and the page's byte offset in its file;
/// a WAL page also binds its whole frame header in clear (page number,
/// commit size, salts and the checksums SQLite computed), so a header
/// changed on disk makes the page fail to open.
pub fn associated_data(
    format: u8,
    generation: KeyGeneration,
    role: FileRole,
    offset: u64,
    frame_header: Option<&FrameHeader>,
) -> AssociatedData {
    let mut bytes = [0u8; MAX_ASSOCIATED_DATA_LEN];
    bytes[0] = format;
    bytes[1..1 + GENERATION_LEN].copy_from_slice(&generation.to_be_bytes());
    bytes[1 + GENERATION_LEN] = role.code();
    let offset_at = 2 + GENERATION_LEN;
    bytes[offset_at..offset_at + 8].copy_from_slice(&offset.to_be_bytes());
    let mut len = offset_at + 8;
    if let Some(header) = frame_header {
        bytes[len..len + FRAME_HEADER_LEN].copy_from_slice(&header.0);
        len += FRAME_HEADER_LEN;
    }
    AssociatedData { bytes, len }
}

/// A WAL frame header as SQLite wrote it: page number, commit size, two
/// salts and two checksum words, each a big-endian `u32`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader(pub [u8; FRAME_HEADER_LEN]);

impl FrameHeader {
    /// The header at the start of `frame`.
    pub fn of(frame: &Frame) -> Self {
        Self(array(frame))
    }

    /// The database page this frame carries.
    pub fn page_number(&self) -> u32 {
        u32::from_be_bytes(array(&self.0))
    }

    /// Whether this frame ends a transaction: its commit size, the
    /// database size in pages after the commit, is not zero.
    pub fn is_commit(&self) -> bool {
        self.0[COMMIT_SIZE_AT..SALTS_AT] != [0; SALTS_AT - COMMIT_SIZE_AT]
    }

    /// The two salts, which equal the WAL header's in every frame of the
    /// current WAL.
    pub fn salts(&self) -> Salts {
        array(&self.0[SALTS_AT..])
    }

    /// What the checksum mask is computed over: the frame's byte offset in
    /// the WAL, then the header's first 16 bytes, which stay in clear.
    pub fn mask_input(&self, frame_offset: u64) -> [u8; 8 + CHECKSUM_AT] {
        let mut input = [0u8; 8 + CHECKSUM_AT];
        input[..8].copy_from_slice(&frame_offset.to_be_bytes());
        input[8..].copy_from_slice(&self.0[..CHECKSUM_AT]);
        input
    }

    /// XORs the checksum words with `mask`; applying it twice restores
    /// them.
    pub fn apply_mask(&mut self, mask: &[u8; CHECKSUM_LEN]) {
        for (byte, mask_byte) in self.0[CHECKSUM_AT..].iter_mut().zip(mask) {
            *byte ^= mask_byte;
        }
    }
}

/// A frame's header and page, borrowed apart.
pub fn split_frame(frame: &mut Frame) -> (&mut [u8; FRAME_HEADER_LEN], &mut Page) {
    let (header, page) = frame.split_at_mut(FRAME_HEADER_LEN);
    match (header.try_into(), page.try_into()) {
        (Ok(header), Ok(page)) => (header, page),
        _ => unreachable!("a frame is its header followed by one page"),
    }
}

/// The salts of a WAL file header.
pub fn wal_header_salts(header: &[u8; WAL_HEADER_LEN]) -> Salts {
    array(&header[WAL_HEADER_SALTS])
}

/// The byte offset of WAL frame `index` (counting from 0).
pub fn frame_offset(index: u64) -> u64 {
    WAL_HEADER_LEN as u64 + index * FRAME_LEN as u64
}

/// The frames a WAL access of `len` bytes at `offset` touches, without the
/// WAL header: an empty range when it touches the header only.
pub fn frames_touched(offset: u64, len: usize) -> Range<u64> {
    let start = offset.max(WAL_HEADER_LEN as u64);
    let end = offset + len as u64;
    if end <= start {
        return 0..0;
    }
    let first = (start - WAL_HEADER_LEN as u64) / FRAME_LEN as u64;
    let last = (end - 1 - WAL_HEADER_LEN as u64) / FRAME_LEN as u64;
    first..last + 1
}

/// The pages a database access of `len` bytes at `offset` touches.
pub fn pages_touched(offset: u64, len: usize) -> Range<u64> {
    if len == 0 {
        return 0..0;
    }
    let end = offset + len as u64;
    offset / PAGE_SIZE as u64..(end - 1) / PAGE_SIZE as u64 + 1
}

/// The part of `[start, start + len)` that `[offset, offset + access_len)`
/// covers, as ranges into the unit and into the access buffer.
pub fn overlap(
    start: u64,
    len: usize,
    offset: u64,
    access_len: usize,
) -> (Range<usize>, Range<usize>) {
    let low = start.max(offset);
    let high = (start + len as u64).min(offset + access_len as u64);
    let in_unit = (low - start) as usize..(high - start) as usize;
    let in_access = (low - offset) as usize..(high - offset) as usize;
    (in_unit, in_access)
}

/// What a WAL write covers. SQLite writes the WAL header, then each frame
/// as its header followed by its page; a page rewritten within one
/// transaction is written alone, and a checksum rewrite writes a header
/// alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalWrite {
    /// Bytes of the WAL file header.
    FileHeader,
    /// The header of frame `index`.
    FrameHeader(u64),
    /// The page of frame `index`.
    FramePage(u64),
    /// Header and page of frame `index` in one write.
    WholeFrame(u64),
    /// Anything else: refused, since a seal covers whole pages.
    Partial,
}

/// Classifies a WAL write of `len` bytes at `offset`.
pub fn classify_wal_write(offset: u64, len: usize) -> WalWrite {
    let end = offset + len as u64;
    if end <= WAL_HEADER_LEN as u64 {
        return WalWrite::FileHeader;
    }
    if offset < WAL_HEADER_LEN as u64 {
        return WalWrite::Partial;
    }
    let index = (offset - WAL_HEADER_LEN as u64) / FRAME_LEN as u64;
    let within = offset - frame_offset(index);
    match (within, len) {
        (0, FRAME_HEADER_LEN) => WalWrite::FrameHeader(index),
        (0, FRAME_LEN) => WalWrite::WholeFrame(index),
        (within, PAGE_SIZE) if within == FRAME_HEADER_LEN as u64 => WalWrite::FramePage(index),
        _ => WalWrite::Partial,
    }
}

/// Why a page 1 does not have the sealed layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError {
    /// Page 1 does not start with the SQLite magic string.
    NotADatabaseHeader,
    /// Page 1 declares another page size (SQLite stores 65536 as 1).
    PageSize(u32),
    /// Page 1 declares another number of reserved bytes.
    ReservedBytes(u8),
}

impl fmt::Display for LayoutError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LayoutError::NotADatabaseHeader => {
                formatter.write_str("page 1 does not start with the SQLite header")
            }
            LayoutError::PageSize(size) => {
                write!(
                    formatter,
                    "page 1 declares {size}-byte pages, not {PAGE_SIZE}"
                )
            }
            LayoutError::ReservedBytes(reserved) => write!(
                formatter,
                "page 1 declares {reserved} reserved bytes, not {RESERVED_BYTES}"
            ),
        }
    }
}

/// Checks that page 1 declares 4096-byte pages and 32 reserved bytes, so
/// every later page of the database leaves room for its seal.
pub fn check_page_one(page: &Page) -> Result<(), LayoutError> {
    if page[..SQLITE_MAGIC.len()] != SQLITE_MAGIC[..] {
        return Err(LayoutError::NotADatabaseHeader);
    }
    let declared = u32::from(u16::from_be_bytes(array(&page[PAGE_SIZE_FIELD])));
    let page_size = if declared == 1 { 65_536 } else { declared };
    if page_size != PAGE_SIZE as u32 {
        return Err(LayoutError::PageSize(page_size));
    }
    let reserved = page[RESERVED_FIELD_AT];
    if usize::from(reserved) != RESERVED_BYTES {
        return Err(LayoutError::ReservedBytes(reserved));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generation(value: u32) -> KeyGeneration {
        KeyGeneration::new(value).expect("a 24-bit generation")
    }

    fn sample_page() -> Box<Page> {
        let mut page = Box::new([0u8; PAGE_SIZE]);
        for (index, byte) in page[..PAYLOAD_LEN].iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        page
    }

    #[test]
    fn the_reserved_bytes_hold_tag_nonce_format_and_generation_at_the_s2_offsets() {
        assert_eq!(PAYLOAD_LEN, 4064);
        assert_eq!(
            (TAG_AT, NONCE_AT, FORMAT_AT, GENERATION_AT),
            (4064, 4080, 4092, 4093)
        );
        let mut page = sample_page();
        let nonce: [u8; NONCE_LEN] = std::array::from_fn(|index| 0xa0 + index as u8);
        let tag: [u8; TAG_LEN] = std::array::from_fn(|index| 0x10 + index as u8);
        write_trailer(&mut page, generation(0x01_02_03), &nonce, &tag);
        assert_eq!(page[4064..4080], tag);
        assert_eq!(page[4080..4092], nonce);
        assert_eq!(page[4092], FORMAT_V1);
        assert_eq!(page[4093..4096], [1, 2, 3]);
        assert_eq!(
            read_trailer(&page),
            Trailer::Sealed {
                format: FORMAT_V1,
                generation: generation(0x01_02_03),
                nonce,
                tag
            }
        );
        let payload_before = page[..PAYLOAD_LEN].to_vec();
        clear_trailer(&mut page);
        assert_eq!(read_trailer(&page), Trailer::Unwritten);
        assert_eq!(page[..PAYLOAD_LEN], payload_before[..]);
    }

    #[test]
    fn a_single_non_zero_reserved_byte_is_a_seal_not_an_unwritten_page() {
        for position in PAYLOAD_LEN..PAGE_SIZE {
            let mut page = Box::new([0u8; PAGE_SIZE]);
            page[position] = 1;
            assert!(
                matches!(read_trailer(&page), Trailer::Sealed { .. }),
                "{position}"
            );
        }
        let mut payload_only = Box::new([0u8; PAGE_SIZE]);
        payload_only[0] = 1;
        assert_eq!(read_trailer(&payload_only), Trailer::Unwritten);
    }

    #[test]
    fn the_largest_24_bit_generation_round_trips() {
        let mut page = sample_page();
        let largest = generation(KeyGeneration::MAX);
        write_trailer(&mut page, largest, &[0; NONCE_LEN], &[0; TAG_LEN]);
        assert!(matches!(
            read_trailer(&page),
            Trailer::Sealed { generation, .. } if generation == largest
        ));
    }

    #[test]
    fn database_associated_data_binds_format_generation_role_and_offset() {
        let seven = generation(7);
        let data = associated_data(FORMAT_V1, seven, FileRole::Database, 8192, None);
        assert_eq!(data.as_ref(), [1, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0x20, 0]);
        let others = [
            associated_data(2, seven, FileRole::Database, 8192, None),
            associated_data(FORMAT_V1, generation(8), FileRole::Database, 8192, None),
            associated_data(FORMAT_V1, seven, FileRole::Wal, 8192, None),
            associated_data(FORMAT_V1, seven, FileRole::Database, 4096, None),
        ];
        for other in others {
            assert_ne!(other.as_ref(), data.as_ref());
        }
    }

    #[test]
    fn wal_associated_data_appends_the_whole_frame_header() {
        let header = FrameHeader(std::array::from_fn(|index| index as u8 + 1));
        let seven = generation(7);
        let data = associated_data(FORMAT_V1, seven, FileRole::Wal, 56, Some(&header));
        assert_eq!(data.as_ref().len(), MAX_ASSOCIATED_DATA_LEN);
        assert_eq!(
            data.as_ref()[..13],
            [1, 0, 0, 7, 1, 0, 0, 0, 0, 0, 0, 0, 56]
        );
        assert_eq!(data.as_ref()[13..], header.0);
        for field in 0..FRAME_HEADER_LEN {
            let mut changed = header;
            changed.0[field] ^= 1;
            assert_ne!(
                associated_data(FORMAT_V1, seven, FileRole::Wal, 56, Some(&changed)).as_ref(),
                data.as_ref(),
                "header byte {field} is bound"
            );
        }
    }

    #[test]
    fn a_split_frame_is_its_header_then_its_page() {
        let mut frame: Box<Frame> = Box::new(std::array::from_fn(|index| (index % 256) as u8));
        let (header, page) = split_frame(&mut frame);
        assert_eq!(
            header[..],
            (0..FRAME_HEADER_LEN as u8).collect::<Vec<_>>()[..]
        );
        assert_eq!(page[0], FRAME_HEADER_LEN as u8);
        page[PAGE_SIZE - 1] = 0xee;
        assert_eq!(frame[FRAME_LEN - 1], 0xee);
    }

    #[test]
    fn frame_header_fields_are_read_big_endian() {
        let mut bytes = [0u8; FRAME_HEADER_LEN];
        bytes[..4].copy_from_slice(&7u32.to_be_bytes());
        bytes[4..8].copy_from_slice(&42u32.to_be_bytes());
        bytes[8..16].copy_from_slice(&[9, 8, 7, 6, 5, 4, 3, 2]);
        let header = FrameHeader(bytes);
        assert_eq!(header.page_number(), 7);
        assert!(header.is_commit());
        assert_eq!(header.salts(), [9, 8, 7, 6, 5, 4, 3, 2]);
        let mut within_a_transaction = header;
        within_a_transaction.0[4..8].fill(0);
        assert!(!within_a_transaction.is_commit());
        let mut wal_header = [0u8; WAL_HEADER_LEN];
        wal_header[16..24].copy_from_slice(&[9, 8, 7, 6, 5, 4, 3, 2]);
        assert_eq!(wal_header_salts(&wal_header), header.salts());
    }

    #[test]
    fn the_checksum_mask_covers_only_the_checksum_words_and_is_an_involution() {
        let header = FrameHeader(std::array::from_fn(|index| index as u8));
        let mask: [u8; CHECKSUM_LEN] = [0xff, 1, 2, 3, 4, 5, 6, 0x80];
        let mut masked = header;
        masked.apply_mask(&mask);
        assert_eq!(masked.0[..16], header.0[..16]);
        assert_ne!(masked.0[16..], header.0[16..]);
        masked.apply_mask(&mask);
        assert_eq!(masked, header);
    }

    #[test]
    fn the_mask_input_is_the_frame_offset_then_the_clear_header_fields() {
        let header = FrameHeader(std::array::from_fn(|index| index as u8 + 100));
        let input = header.mask_input(0x0102);
        assert_eq!(input[..8], 0x0102u64.to_be_bytes());
        assert_eq!(input[8..], header.0[..16]);
    }

    #[test]
    fn wal_geometry_follows_header_and_frames() {
        assert_eq!(frame_offset(0), 32);
        assert_eq!(frame_offset(3), 32 + 3 * 4120);
        assert_eq!(frames_touched(0, 32), 0..0);
        assert_eq!(frames_touched(0, 33), 0..1);
        assert_eq!(frames_touched(frame_offset(2), FRAME_LEN), 2..3);
        assert_eq!(frames_touched(frame_offset(2) + 16, 8), 2..3);
        assert_eq!(frames_touched(frame_offset(2) + 4119, 2), 2..4);
    }

    #[test]
    fn database_accesses_map_to_whole_pages() {
        assert_eq!(pages_touched(0, 100), 0..1);
        assert_eq!(pages_touched(24, 16), 0..1);
        assert_eq!(pages_touched(4096, 8192), 1..3);
        assert_eq!(pages_touched(4095, 2), 0..2);
        assert_eq!(pages_touched(0, 0), 0..0);
    }

    #[test]
    fn overlap_gives_matching_ranges_in_unit_and_access() {
        assert_eq!(overlap(4096, 4096, 4096 + 24, 16), (24..40, 0..16));
        assert_eq!(overlap(0, 4096, 4000, 200), (4000..4096, 0..96));
        assert_eq!(overlap(4096, 4096, 4000, 200), (0..104, 96..200));
    }

    #[test]
    fn wal_writes_are_classified_by_what_they_cover() {
        let frame = frame_offset(5);
        assert_eq!(classify_wal_write(0, 32), WalWrite::FileHeader);
        assert_eq!(classify_wal_write(24, 8), WalWrite::FileHeader);
        assert_eq!(classify_wal_write(frame, 24), WalWrite::FrameHeader(5));
        assert_eq!(classify_wal_write(frame + 24, 4096), WalWrite::FramePage(5));
        assert_eq!(
            classify_wal_write(frame, FRAME_LEN),
            WalWrite::WholeFrame(5)
        );
        for (offset, len) in [
            (16, 32),
            (frame + 1, 24),
            (frame, 23),
            (frame + 24, 4095),
            (frame + 25, 4096),
            (frame + 16, 8),
            (frame, 8192),
        ] {
            assert_eq!(
                classify_wal_write(offset, len),
                WalWrite::Partial,
                "{offset} {len}"
            );
        }
    }

    fn page_one(page_size_field: u16, reserved: u8) -> Box<Page> {
        let mut page = Box::new([0u8; PAGE_SIZE]);
        page[..16].copy_from_slice(SQLITE_MAGIC);
        page[16..18].copy_from_slice(&page_size_field.to_be_bytes());
        page[20] = reserved;
        page
    }

    #[test]
    fn page_one_must_declare_4096_byte_pages_and_32_reserved_bytes() {
        assert_eq!(check_page_one(&page_one(4096, 32)), Ok(()));
        assert_eq!(
            check_page_one(&page_one(8192, 32)),
            Err(LayoutError::PageSize(8192))
        );
        assert_eq!(
            check_page_one(&page_one(1, 32)),
            Err(LayoutError::PageSize(65_536))
        );
        assert_eq!(
            check_page_one(&page_one(4096, 0)),
            Err(LayoutError::ReservedBytes(0))
        );
        let mut no_magic = page_one(4096, 32);
        no_magic[0] = b's';
        assert_eq!(
            check_page_one(&no_magic),
            Err(LayoutError::NotADatabaseHeader)
        );
    }
}
