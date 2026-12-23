//! The mail the server must take (NFR-4), for the tests that measure how it
//! does.

/// The messages the server must take in a second.
pub const REQUIRED_PER_SECOND: u32 = 10;

/// The sizes of the mix, each as often as the others: mail without a file,
/// then with one or more.
pub const SIZES: [usize; 11] = [
    4_000, 9_000, 20_000, 35_000, 60_000, 75_000, 95_000, 150_000, 300_000, 900_000, 4_000_000,
];
