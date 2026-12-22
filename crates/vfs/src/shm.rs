//! The WAL shared memory (wal-index) in process memory: one region set and
//! one lock table per database, shared by every connection of the process,
//! with the lock semantics of SQLite's unix VFS. No `-shm` file exists, so
//! the wal-index, which holds the last frame checksum, never reaches the
//! disk. This only holds with one process per database (the crate root's
//! lock precondition).
//!
//! No SQLite call is made here, so the nightly tier runs these tests,
//! including the region allocation, under Miri.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ptr::NonNull;
use std::sync::atomic::{Ordering, fence};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Lock slots of the wal-index (`SQLITE_SHM_NLOCK`).
pub const LOCK_SLOTS: usize = 8;
/// `WAL_RECOVER_LOCK` of SQLite's `wal.c`: held exclusive while a
/// connection rebuilds the wal-index from the WAL file.
const RECOVER_LOCK: usize = 2;
/// SQLite maps wal-index regions of 32 KiB; the alignment covers the
/// 8-byte atomics it keeps in them.
const REGION_ALIGN: usize = 8;

/// Why a region could not be mapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    /// A region size other than the first one asked for, or zero.
    RegionSize,
    /// The allocator refused a region.
    OutOfMemory,
}

/// Why a lock call failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockError {
    /// Another connection holds a slot of the range.
    Busy,
    /// The range is empty or goes past the lock slots.
    InvalidRange,
}

/// What a lock call asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockRequest {
    /// Take a shared lock on one slot.
    Shared,
    /// Take exclusive locks on a range of slots.
    Exclusive,
    /// Release a shared lock.
    UnlockShared,
    /// Release exclusive locks.
    UnlockExclusive,
}

/// The locks one connection holds, as bit masks over the slots.
#[derive(Debug, Default)]
pub struct ShmHandle {
    attached: bool,
    shared: u16,
    exclusive: u16,
}

/// The wal-index regions: zeroed heap blocks of one size, handed to SQLite
/// as raw pointers and freed only when no connection is attached.
struct Regions {
    blocks: Vec<NonNull<u8>>,
    layout: Option<Layout>,
}

#[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
// SAFETY: the blocks are heap allocations owned by this value alone; the
// pointers SQLite holds into them are used under SQLite's own wal-index
// locking, and the blocks are only freed once no connection is attached.
unsafe impl Send for Regions {}

impl Regions {
    const fn new() -> Self {
        Self {
            blocks: Vec::new(),
            layout: None,
        }
    }

    #[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
    fn map(&mut self, index: usize, size: usize, extend: bool) -> Result<*mut u8, MapError> {
        let layout = match self.layout {
            Some(layout) if layout.size() == size => layout,
            Some(_) => return Err(MapError::RegionSize),
            None => {
                if size == 0 {
                    return Err(MapError::RegionSize);
                }
                let layout = Layout::from_size_align(size, REGION_ALIGN)
                    .map_err(|_| MapError::RegionSize)?;
                self.layout = Some(layout);
                layout
            }
        };
        if index >= self.blocks.len() && !extend {
            return Ok(std::ptr::null_mut());
        }
        while self.blocks.len() <= index {
            // SAFETY: the layout has a non-zero size (checked above) and a
            // valid alignment.
            let block = unsafe { alloc_zeroed(layout) };
            let block = NonNull::new(block).ok_or(MapError::OutOfMemory)?;
            self.blocks.push(block);
        }
        Ok(self.blocks[index].as_ptr())
    }

    #[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
    fn release(&mut self) {
        if let Some(layout) = self.layout.take() {
            for block in self.blocks.drain(..) {
                // SAFETY: every block was allocated by `map` with this
                // layout, and draining removes it, so it is freed once.
                unsafe { dealloc(block.as_ptr(), layout) };
            }
        }
    }
}

impl Drop for Regions {
    fn drop(&mut self) {
        self.release();
    }
}

/// Per slot: the number of shared holders, or -1 when held exclusive.
#[derive(Debug, Default)]
struct LockTable {
    slots: [i32; LOCK_SLOTS],
}

impl LockTable {
    fn mask(first: usize, count: usize) -> Option<u16> {
        let end = first.checked_add(count)?;
        if count == 0 || end > LOCK_SLOTS {
            return None;
        }
        Some(((1u32 << end) - (1u32 << first)) as u16)
    }

    fn apply(
        &mut self,
        handle: &mut ShmHandle,
        first: usize,
        count: usize,
        request: LockRequest,
    ) -> Result<(), LockError> {
        let Some(mask) = Self::mask(first, count) else {
            return Err(LockError::InvalidRange);
        };
        let range = first..first + count;
        match request {
            LockRequest::UnlockShared => {
                if handle.shared & mask != 0 {
                    for slot in &mut self.slots[range] {
                        *slot -= 1;
                    }
                    handle.shared &= !mask;
                }
            }
            LockRequest::UnlockExclusive => {
                if handle.exclusive & mask != 0 {
                    self.slots[range].fill(0);
                    handle.exclusive &= !mask;
                }
            }
            LockRequest::Shared => {
                if handle.shared & mask == 0 {
                    if self.slots[range.clone()].iter().any(|&slot| slot < 0) {
                        return Err(LockError::Busy);
                    }
                    for slot in &mut self.slots[range] {
                        *slot += 1;
                    }
                    handle.shared |= mask;
                }
            }
            LockRequest::Exclusive => {
                if self.slots[range.clone()].iter().any(|&slot| slot != 0) {
                    return Err(LockError::Busy);
                }
                self.slots[range].fill(-1);
                handle.exclusive |= mask;
            }
        }
        Ok(())
    }

    fn release_all(&mut self, handle: &mut ShmHandle) {
        for (slot, value) in self.slots.iter_mut().enumerate() {
            let bit = 1u16 << slot;
            if handle.shared & bit != 0 {
                *value -= 1;
            }
            if handle.exclusive & bit != 0 {
                *value = 0;
            }
        }
        handle.shared = 0;
        handle.exclusive = 0;
    }
}

struct ShmState {
    regions: Regions,
    locks: LockTable,
    users: usize,
}

/// The wal-index of one database.
pub struct SharedMemory {
    state: Mutex<ShmState>,
}

impl SharedMemory {
    /// An empty wal-index: SQLite rebuilds it from the WAL on first use.
    pub const fn new() -> Self {
        Self {
            state: Mutex::new(ShmState {
                regions: Regions::new(),
                locks: LockTable {
                    slots: [0; LOCK_SLOTS],
                },
                users: 0,
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, ShmState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn attach(state: &mut ShmState, handle: &mut ShmHandle) {
        if !handle.attached {
            handle.attached = true;
            state.users += 1;
        }
    }

    /// Region `index` of `size` bytes: allocated zeroed when `extend` is
    /// set and it does not exist yet, null when it does not exist and
    /// `extend` is not set.
    pub fn map(
        &self,
        handle: &mut ShmHandle,
        index: usize,
        size: usize,
        extend: bool,
    ) -> Result<*mut u8, MapError> {
        let mut state = self.state();
        Self::attach(&mut state, handle);
        state.regions.map(index, size, extend)
    }

    /// Takes or releases `count` lock slots from `first`, with the unix
    /// VFS's semantics between the connections of this process.
    pub fn lock(
        &self,
        handle: &mut ShmHandle,
        first: usize,
        count: usize,
        request: LockRequest,
    ) -> Result<(), LockError> {
        let mut state = self.state();
        Self::attach(&mut state, handle);
        state.locks.apply(handle, first, count, request)
    }

    /// A full memory barrier between the connections of this process.
    pub fn barrier(&self) {
        fence(Ordering::SeqCst);
        drop(self.state());
    }

    /// Releases every lock of `handle`; when no connection is attached any
    /// more, the regions are freed, so the next connection rebuilds the
    /// wal-index from the WAL file.
    pub fn detach(&self, handle: &mut ShmHandle) {
        if !handle.attached {
            return;
        }
        let mut state = self.state();
        state.locks.release_all(handle);
        handle.attached = false;
        state.users -= 1;
        if state.users == 0 {
            state.regions.release();
            state.locks = LockTable::default();
        }
    }

    /// Whether a connection of this process is rebuilding the wal-index.
    pub fn recovering(&self) -> bool {
        self.state().locks.slots[RECOVER_LOCK] < 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REGION: usize = 32 * 1024;

    #[test]
    #[allow(unsafe_code, reason = "registered in crates/vfs/UNSAFE.md")]
    fn regions_are_zeroed_stable_and_writable() {
        let shared = SharedMemory::new();
        let mut handle = ShmHandle::default();
        assert_eq!(
            shared.map(&mut handle, 1, REGION, false),
            Ok(std::ptr::null_mut())
        );
        let second = shared.map(&mut handle, 1, REGION, true).expect("region 1");
        let first = shared.map(&mut handle, 0, REGION, false).expect("region 0");
        assert!(!first.is_null() && !second.is_null());
        assert_eq!(shared.map(&mut handle, 1, REGION, false), Ok(second));
        // SAFETY: `second` is a live region of REGION bytes; this test is
        // its only user.
        let region = unsafe { std::slice::from_raw_parts_mut(second, REGION) };
        assert!(region.iter().all(|&byte| byte == 0));
        region[REGION - 1] = 7;
        assert_eq!(
            shared.map(&mut handle, 2, REGION / 2, true),
            Err(MapError::RegionSize)
        );
        shared.detach(&mut handle);
        let mut again = ShmHandle::default();
        let fresh = shared.map(&mut again, 1, REGION, true).expect("rebuilt");
        // SAFETY: `fresh` is a live region of REGION bytes, the only one.
        let rebuilt = unsafe { std::slice::from_raw_parts(fresh, REGION) };
        assert_eq!(rebuilt[REGION - 1], 0, "a detached wal-index starts empty");
        shared.detach(&mut again);
    }

    #[test]
    fn a_zero_region_size_is_refused() {
        let shared = SharedMemory::new();
        let mut handle = ShmHandle::default();
        assert_eq!(
            shared.map(&mut handle, 0, 0, true),
            Err(MapError::RegionSize)
        );
        shared.detach(&mut handle);
    }

    #[test]
    fn shared_locks_stack_and_exclude_an_exclusive_one() {
        let shared = SharedMemory::new();
        let (mut a, mut b, mut c) = (
            ShmHandle::default(),
            ShmHandle::default(),
            ShmHandle::default(),
        );
        assert_eq!(shared.lock(&mut a, 3, 1, LockRequest::Shared), Ok(()));
        assert_eq!(shared.lock(&mut b, 3, 1, LockRequest::Shared), Ok(()));
        assert_eq!(
            shared.lock(&mut c, 3, 1, LockRequest::Exclusive),
            Err(LockError::Busy)
        );
        assert_eq!(shared.lock(&mut a, 3, 1, LockRequest::UnlockShared), Ok(()));
        assert_eq!(
            shared.lock(&mut c, 3, 1, LockRequest::Exclusive),
            Err(LockError::Busy)
        );
        assert_eq!(shared.lock(&mut b, 3, 1, LockRequest::UnlockShared), Ok(()));
        assert_eq!(shared.lock(&mut c, 3, 1, LockRequest::Exclusive), Ok(()));
        assert_eq!(
            shared.lock(&mut a, 3, 1, LockRequest::Shared),
            Err(LockError::Busy)
        );
        for handle in [&mut a, &mut b, &mut c] {
            shared.detach(handle);
        }
    }

    #[test]
    fn an_exclusive_range_is_busy_if_any_slot_is_held() {
        let shared = SharedMemory::new();
        let (mut a, mut b) = (ShmHandle::default(), ShmHandle::default());
        assert_eq!(shared.lock(&mut a, 5, 1, LockRequest::Shared), Ok(()));
        assert_eq!(
            shared.lock(&mut b, 3, 5, LockRequest::Exclusive),
            Err(LockError::Busy)
        );
        assert_eq!(shared.lock(&mut b, 3, 2, LockRequest::Exclusive), Ok(()));
        assert_eq!(
            shared.lock(&mut a, 4, 1, LockRequest::Shared),
            Err(LockError::Busy)
        );
        assert_eq!(
            shared.lock(&mut b, 3, 2, LockRequest::UnlockExclusive),
            Ok(())
        );
        assert_eq!(shared.lock(&mut a, 4, 1, LockRequest::Shared), Ok(()));
        shared.detach(&mut a);
        shared.detach(&mut b);
    }

    #[test]
    fn a_shared_lock_taken_twice_counts_once() {
        let shared = SharedMemory::new();
        let (mut a, mut b) = (ShmHandle::default(), ShmHandle::default());
        assert_eq!(shared.lock(&mut a, 0, 1, LockRequest::Shared), Ok(()));
        assert_eq!(shared.lock(&mut a, 0, 1, LockRequest::Shared), Ok(()));
        assert_eq!(shared.lock(&mut a, 0, 1, LockRequest::UnlockShared), Ok(()));
        assert_eq!(shared.lock(&mut b, 0, 1, LockRequest::Exclusive), Ok(()));
        shared.detach(&mut a);
        shared.detach(&mut b);
    }

    #[test]
    fn ranges_outside_the_slots_are_refused() {
        let shared = SharedMemory::new();
        let mut handle = ShmHandle::default();
        assert_eq!(
            shared.lock(&mut handle, 7, 2, LockRequest::Exclusive),
            Err(LockError::InvalidRange)
        );
        assert_eq!(
            shared.lock(&mut handle, 0, 0, LockRequest::Shared),
            Err(LockError::InvalidRange)
        );
        assert_eq!(
            shared.lock(&mut handle, usize::MAX, 2, LockRequest::Shared),
            Err(LockError::InvalidRange)
        );
        shared.detach(&mut handle);
    }

    #[test]
    fn detaching_releases_the_handles_locks_and_the_recover_lock_is_visible() {
        let shared = SharedMemory::new();
        let (mut a, mut b) = (ShmHandle::default(), ShmHandle::default());
        assert_eq!(
            shared.lock(&mut a, RECOVER_LOCK, 1, LockRequest::Exclusive),
            Ok(())
        );
        assert!(shared.recovering());
        assert_eq!(shared.lock(&mut a, 4, 1, LockRequest::Shared), Ok(()));
        assert_eq!(shared.lock(&mut b, 0, 1, LockRequest::Shared), Ok(()));
        shared.detach(&mut a);
        assert!(!shared.recovering());
        assert_eq!(shared.lock(&mut b, 4, 1, LockRequest::Exclusive), Ok(()));
        shared.detach(&mut b);
        shared.detach(&mut b);
    }
}
