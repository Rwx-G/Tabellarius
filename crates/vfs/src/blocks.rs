//! Reads of a database file by blocks, for a query that has many pages to wait
//! for ([`EncryptedDatabase::read_by_blocks`]).
//!
//! The pages of one table are rarely in a row in the file: those written in the
//! same months lie among those of the other tables, and those that were free
//! are used again the last one first. The system then reads ahead of nothing,
//! and each page is a wait of its own for the disk. So the block a page is in
//! is read before the page, once, which costs a disk little more than the page
//! alone.
//!
//! What is read so is dropped: it is in the memory of the system, where the
//! page is then read as always. Nothing SQLite is given comes from here, so
//! there is nothing to keep up to date with what is written meanwhile.
//!
//! [`EncryptedDatabase::read_by_blocks`]: crate::EncryptedDatabase::read_by_blocks

use crate::ffi::InnerFile;

/// The last blocks read that are remembered. A block that is read again costs
/// a copy in memory.
const REMEMBERED: usize = 256;

pub(crate) struct Blocks {
    buffer: Vec<u8>,
    /// The places in the file of the last blocks read, by blocks.
    read: Vec<u64>,
    /// Which one of them the next takes the place of, once all are taken.
    oldest: usize,
}

impl Blocks {
    /// Blocks of so many bytes, or none for zero.
    pub(crate) fn of(bytes: usize) -> Option<Self> {
        (bytes > 0).then(|| Self {
            buffer: vec![0; bytes],
            read: Vec::with_capacity(REMEMBERED),
            oldest: 0,
        })
    }

    /// The place of the block with the byte at `offset`, unless it was read.
    fn unread(&mut self, offset: u64) -> Option<u64> {
        let block = offset / self.buffer.len() as u64;
        if self.read.contains(&block) {
            return None;
        }
        if self.read.len() < REMEMBERED {
            self.read.push(block);
        } else {
            self.read[self.oldest] = block;
            self.oldest = (self.oldest + 1) % REMEMBERED;
        }
        Some(block * self.buffer.len() as u64)
    }

    /// Reads the block with the byte at `offset` of `file`. A failure is no
    /// matter: the read of the page itself says it.
    pub(crate) fn read(&mut self, file: &InnerFile, offset: u64) {
        if let Some(start) = self.unread(offset) {
            #[cfg(feature = "fault-injection")]
            crate::read_log::note(crate::layout::FileRole::Database, start, self.buffer.len());
            let _ = file.read(&mut self.buffer, start);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_is_read_once_while_it_is_remembered() {
        assert!(Blocks::of(0).is_none());
        let mut blocks = Blocks::of(100).expect("some bytes");
        assert_eq!(blocks.unread(250), Some(200));
        assert_eq!(blocks.unread(299), None);
        assert_eq!(blocks.unread(199), Some(100));
        for block in 3..=REMEMBERED as u64 + 1 {
            assert_eq!(blocks.unread(block * 100), Some(block * 100));
        }
        assert_eq!(blocks.unread(150), None);
        assert_eq!(blocks.unread(250), Some(200), "the oldest was forgotten");
        assert_eq!(blocks.unread(150), Some(100), "then the next one");
        assert_eq!(blocks.unread(350), Some(300));
    }
}
