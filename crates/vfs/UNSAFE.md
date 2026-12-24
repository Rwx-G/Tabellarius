# `unsafe` register of `tabellarius-vfs`

The crate root denies `unsafe_code` and `clippy::undocumented_unsafe_blocks`.
Each item below carries a local `#[allow(unsafe_code)]`, and each `unsafe`
block or `unsafe impl` in it a `// SAFETY:` comment. One row per item: the
file (relative to `crates/vfs`), the function or `impl`, what its `unsafe`
code assumes, and why that holds.

`crates/tabellarius/tests/unsafe_register.rs` fails the PR tier when an
`allow` or `expect` of `unsafe_code` (alone, among other lints, or inside a
`cfg_attr`) has no row here, or a row names an item that no longer has
one. It scans every Rust file of the crate, `build.rs` included, and also
fails on an inner `#![allow(unsafe_code)]` and on any allow of
`clippy::undocumented_unsafe_blocks`.

Callbacks are reached only through the method tables this crate hands to
SQLite. SQLite calls an open file from one thread at a time (the
connection's own thread, or under its mutex), so a file's state is never
aliased.

| File | Function | Assumes | Why it holds |
|------|----------|---------|--------------|
| `src/clock.rs` | `system_clock_is_synchronized` | The C library's `adjtimex` takes a `struct timex` it may write whole, and changes the clock only for a non-zero `modes`. | The struct is a live local with the kernel's layout for 64-bit systems, whose size is asserted at compile time; it is all zeros, `modes` included. |
| `src/shm.rs` | `impl Send for Regions` | The wal-index blocks may move to another thread with their owner. | They are heap blocks owned by `Regions` alone; SQLite reaches them only under its own wal-index locks, and they are freed only when no connection is attached. |
| `src/shm.rs` | `map` | `alloc_zeroed` gets a layout of non-zero size. | The first region size is checked non-zero before the layout is built, and every later region must have that same size. |
| `src/shm.rs` | `release` | Each block is freed once, with the layout it was allocated with. | Blocks are drained from the vector as they are freed, and the layout is the one recorded on the first `map`. |
| `src/shm.rs` | `regions_are_zeroed_stable_and_writable` | The test reads and writes a region through the pointer `map` returned. | The region is live (not detached) and has the size the test asked for; the test is its only user. |
| `src/ffi.rs` | `register_once` | `sqlite3_compileoption_used` gets a NUL-terminated option name. | Each name is a C string literal of `REQUIRED_COMPILE_OPTIONS`. |
| `src/ffi.rs` | `register_vfs` | `sqlite3_vfs_find` gets a NUL-terminated name; the unix VFS pointer stays valid; the registered structure outlives every use. | The name is a C string literal; SQLite never frees a registered VFS; the copy is leaked and its name is a static C string. |
| `src/ffi.rs` | `impl InnerFile` | The pointer is an open unix file whose `pMethods` is its method table; buffers passed match the lengths given. | `InnerFile` is built only by `x_open` after the unix `xOpen` succeeded with a non-null `pMethods`, and closed only by `x_close` right before it is dropped; lengths come from the slices passed. |
| `src/ffi.rs` | `state_of` | `file` is a file `x_open` opened and SQLite has not closed. | SQLite calls the methods of `IO_METHODS` only on files whose `pMethods` `x_open` set, which it does only after storing the state. |
| `src/ffi.rs` | `x_open` | SQLite hands `szOsFile` bytes for the file, a NUL-terminated name, and a WAL name built from its database name; `pAppData` is the unix VFS. | `register_once` sets `szOsFile` to this crate's struct plus the unix file, 8-byte aligned, and `pAppData` to the unix VFS; SQLite documents the name guarantees for `xOpen` and `sqlite3_filename_database`. |
| `src/ffi.rs` | `x_close` | The state pointer came from `Box::into_raw` in `x_open` and is reclaimed once. | SQLite calls `xClose` once per opened file and never uses the file afterwards. |
| `src/ffi.rs` | `buffer_mut` | The buffer is valid for `amount` bytes for the chosen lifetime. | Its only caller, `x_read`, passes SQLite's read buffer, valid for the call. |
| `src/ffi.rs` | `x_read` | The file is open; the buffer holds `amount` writable bytes. | SQLite's `xRead` contract. |
| `src/ffi.rs` | `x_write` | The file is open; the buffer holds `amount` readable bytes. | SQLite's `xWrite` contract. |
| `src/ffi.rs` | `x_truncate` | The file is open. | SQLite's `xTruncate` contract. |
| `src/ffi.rs` | `x_sync` | The file is open. | SQLite's `xSync` contract. |
| `src/ffi.rs` | `x_file_size` | The file is open; the out pointer is valid. | SQLite's `xFileSize` contract. |
| `src/ffi.rs` | `x_lock` | The file is open. | SQLite's `xLock` contract. |
| `src/ffi.rs` | `x_unlock` | The file is open. | SQLite's `xUnlock` contract. |
| `src/ffi.rs` | `x_check_reserved_lock` | The file is open; the out pointer is valid. | SQLite's `xCheckReservedLock` contract. |
| `src/ffi.rs` | `x_file_control` | The file is open; the argument is what SQLite or this crate sent with the opcode; the census opcode carries a live `CensusRequest`, that of the blocks a live `usize`. | Only `run_census` sends the first private opcode, with an exclusive borrow of its request for the whole call, and only `read_by_blocks` the second, with a number of its own; both reach only a main database file, whose role is checked; SQLite passes unknown opcodes through unchanged. |
| `src/ffi.rs` | `x_sector_size` | The file is open. | SQLite's `xSectorSize` contract. |
| `src/ffi.rs` | `x_device_characteristics` | The file is open. | SQLite's `xDeviceCharacteristics` contract. |
| `src/ffi.rs` | `x_shm_map` | The file is open; the out pointer is valid; the region handed out stays valid until unmapped. | SQLite's `xShmMap` contract; regions are freed only once every connection to the database has detached, after `xShmUnmap` or `xClose`. |
| `src/ffi.rs` | `x_shm_lock` | The file is open. | SQLite's `xShmLock` contract. |
| `src/ffi.rs` | `x_shm_barrier` | The file is open. | SQLite's `xShmBarrier` contract. |
| `src/ffi.rs` | `x_shm_unmap` | The file is open. | SQLite's `xShmUnmap` contract. |
| `src/ffi.rs` | `main_file_control` | The connection handle is open; the argument suits the opcode. | The handle comes from a `rusqlite::Connection` borrowed for the call; the callers, `set_reserved_bytes`, `run_census` and `read_by_blocks`, pass the argument their opcode expects. |
| `src/ffi.rs` | `set_reserved_bytes` | `SQLITE_FCNTL_RESERVE_BYTES` reads and writes one `int`. | The argument points to a local `c_int` that lives through the call. |
| `src/ffi.rs` | `run_census` | `x_file_control` may read and write the request during the call. | The request is exclusively borrowed for the call, and SQLite does not interpret the private opcode itself. |
| `src/ffi.rs` | `read_by_blocks` | `x_file_control` may read the number during the call. | It is a local that lives through the call, and SQLite does not interpret the private opcode itself. |
