//! Hostile inputs out of pieces, the same ones at each run.

/// A deterministic choice (xorshift), so that a failure comes back.
pub struct Choice(pub u64);

impl Choice {
    pub fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % bound as u64).expect("below a usize")
    }

    pub fn of<'x>(&mut self, list: &[&'x [u8]]) -> &'x [u8] {
        list[self.below(list.len())]
    }

    /// Up to `most` of `pieces`, one after the other.
    pub fn row(&mut self, pieces: &[&[u8]], most: usize) -> Vec<u8> {
        let count = self.below(most + 1);
        (0..count).flat_map(|_| self.of(pieces).to_vec()).collect()
    }
}

/// `text` with `one` in the place of every `other`.
pub fn replaced(text: &[u8], other: &[u8], one: &[u8]) -> Vec<u8> {
    let mut replaced = Vec::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        if text[at..].starts_with(other) {
            replaced.extend_from_slice(one);
            at += other.len();
        } else {
            replaced.push(text[at]);
            at += 1;
        }
    }
    replaced
}
