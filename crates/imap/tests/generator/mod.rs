//! What the models draw from: a run is made again from its seed.

#![allow(dead_code, reason = "each test binary uses what it needs of it")]

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;

/// The variable that names the seed of a run to do again, as for the models of
/// the store.
pub const SEED: &str = "TABELLARIUS_REPLAY_SEED";

/// The seed asked for, or one of its own for each run.
pub fn seed() -> u64 {
    match std::env::var(SEED) {
        Ok(seed) => seed.parse().expect("a number"),
        Err(_) => RandomState::new().hash_one(SEED),
    }
}

/// SplitMix64.
pub struct Generator(pub u64);

impl Generator {
    /// One for this run, which says its seed.
    pub fn seeded() -> Self {
        let seed = seed();
        println!("the seed of this run: {SEED}={seed}");
        Self(seed)
    }

    pub fn below(&mut self, end: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (mixed ^ (mixed >> 31)) % end
    }

    /// A place among so many.
    pub fn index(&mut self, count: usize) -> usize {
        self.below(count as u64) as usize
    }

    pub fn one_in(&mut self, count: u64) -> bool {
        self.below(count) == 0
    }

    pub fn of<'a, T>(&mut self, all: &'a [T]) -> &'a T {
        &all[self.index(all.len())]
    }

    pub fn some_of(&mut self, choices: &[u32]) -> Vec<u32> {
        let mut picked = choices.to_vec();
        picked.retain(|_| self.one_in(3));
        picked
    }
}
