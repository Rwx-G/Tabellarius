//! The perceptual hash of a picture: what is left of it when only its large
//! shapes are looked at. It is the DCT hash everybody knows, taken twice: of the
//! whole picture, and of what is within its uniform borders, which a sender adds
//! at no cost.
//!
//! The picture is averaged over [`GRID`] by [`GRID`] cells of luma. Of the
//! frequencies of that grid, the lowest [`KEPT`] by [`KEPT`] are kept, without
//! those that are constant along a side, and each gives one bit: whether it is
//! above their median. A picture that is symmetric has nothing in half of them,
//! and gives the bits of others in their place. Encoding a picture again, resizing it or adding noise
//! moves few frequencies across the median.
//!
//! All of it is integer arithmetic, so the same pixels have the same hash on
//! every host and in every build. The decoders may give other pixels in another
//! version: a few bits, as another encoder does.

/// The cells of the grid along each side.
pub(crate) const GRID: usize = 64;

/// The frequencies kept along each side.
const KEPT: usize = 16;

/// The bytes of a look at a picture: a bit for each frequency that is kept.
const LOOK_BYTES: usize = KEPT * KEPT / 8;

/// The bytes of a hash.
pub(crate) const HASH_BYTES: usize = 2 * LOOK_BYTES;

/// The version of the hash, in each of its [`Band`]s. It moves with anything
/// that gives a picture another hash: those that were kept then match nothing
/// any more, and nothing wrongly.
pub const HASH_VERSION: u8 = 1;

/// How many of the bits of two copies of a picture may differ. Measured, with
/// the shares of copies and of other pictures within it, by `hash_tests.rs`.
pub(crate) const COPY_BITS_MAX: u32 = 56;

/// What the frequencies of a picture have to be apart from their median, at
/// the middle of them, for their bits to mean anything: in units of a
/// 1,024th of a level of luma. Below it the noise of an encoder decides them.
const CONTRAST_MIN: i64 = 32;

/// How many times weaker the frequencies a symmetry leaves at zero have to be
/// than the others for the picture to pass for symmetric.
const SYMMETRY_MIN: i64 = 8;

/// The bits of a [`Band`].
const BAND_BITS: usize = 16;

/// The luma of a picture over [`GRID`] by [`GRID`] cells, with 256 to a level.
pub(crate) type Grid = [[i64; GRID]; GRID];

/// The fractional bits of [`COSINES`].
const COSINE_BITS: u32 = 14;

/// The cosine of each multiple of a 128th of a half turn, up to a half turn.
const COSINES: [i64; 2 * GRID + 1] = cosines();

const fn cosines() -> [i64; 2 * GRID + 1] {
    // cos(n + 1) = 2 cos(1) cos(n) - cos(n - 1), with 60 fractional bits: the
    // errors that add up stay far below the 14 that are kept.
    const BITS: u32 = 60;
    // The cosine of a 128th of a half turn.
    const STEP: i128 = 1_152_574_266_204_915_294;
    let mut table = [0; 2 * GRID + 1];
    let (mut before, mut current) = (STEP, 1_i128 << BITS);
    let mut index = 0;
    while index < table.len() {
        let half = 1_i128 << (BITS - COSINE_BITS - 1);
        #[expect(clippy::cast_possible_truncation, reason = "at most 1 << 14")]
        {
            table[index] = ((current + half) >> (BITS - COSINE_BITS)) as i64;
        }
        let next = ((2 * STEP * current) >> BITS) - before;
        before = current;
        current = next;
        index += 1;
    }
    table
}

/// The cosine by which the cell `cell` counts in the frequency `frequency`.
fn cosine(cell: usize, frequency: usize) -> i64 {
    let turn = (2 * cell + 1) * frequency % (4 * GRID);
    COSINES[turn.min(4 * GRID - turn)]
}

/// The hash of a picture. Two pictures that look the same have hashes a few
/// bits apart ([`ImageHash::is_copy_of`]).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ImageHash {
    /// The whole picture.
    whole: Look,
    /// What is within its borders, which is the same when it has none.
    within: Look,
}

/// The bits of one grid.
type Look = [u8; LOOK_BYTES];

/// A picture may be recognized by its hash, so no log shows it.
impl std::fmt::Debug for ImageHash {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ImageHash(..)")
    }
}

/// The highest frequency that is looked at along a side ([`Symmetry`]).
const HIGHEST: usize = 2 * KEPT + 1;

/// The frequencies of a picture, by that down and that across, from 1 on.
type Frequencies = [[i64; HIGHEST]; HIGHEST];

/// A symmetry leaves half of the frequencies at zero, or at what noise makes of
/// it. A hash of a symmetric picture has others in their place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Symmetry {
    None,
    /// The right half is the mirror image of the left one: the odd
    /// frequencies across are zero, and the even ones are those of a half.
    Across,
    /// The same of the lower half.
    Down,
    /// Both.
    Both,
    /// It is the same upside down.
    HalfTurn,
}

impl Symmetry {
    fn of(frequencies: &Frequencies) -> Self {
        // Of the frequencies an ordinary picture is hashed by.
        let strength = |counted: &dyn Fn(usize, usize) -> bool| {
            let mut found: Vec<i64> = kept()
                .filter(|&(down, across)| counted(down, across))
                .map(|(down, across)| frequencies[down - 1][across - 1].abs())
                .collect();
            let half = found.len() / 2;
            *found.select_nth_unstable(half).1
        };
        let lacks = |zero: &dyn Fn(usize, usize) -> bool| {
            let others = strength(&|down, across| !zero(down, across));
            strength(zero).saturating_mul(SYMMETRY_MIN) < others
        };
        match (
            lacks(&|_, across| across % 2 == 1),
            lacks(&|down, _| down % 2 == 1),
        ) {
            (true, true) => Self::Both,
            (true, false) => Self::Across,
            (false, true) => Self::Down,
            (false, false) if lacks(&|down, across| (down + across) % 2 == 1) => Self::HalfTurn,
            (false, false) => Self::None,
        }
    }

    /// The frequency that has the place of this one.
    const fn stand_in(self, (down, across): (usize, usize)) -> (usize, usize) {
        match self {
            Self::HalfTurn if (down + across) % 2 == 1 => (down, across + KEPT + 1),
            Self::None | Self::HalfTurn => (down, across),
            Self::Across => (down, 2 * across),
            Self::Down => (2 * down, across),
            Self::Both => (2 * down, 2 * across),
        }
    }
}

/// The frequencies a hash has a bit for, down and across.
fn kept() -> impl Iterator<Item = (usize, usize)> {
    (0..KEPT * KEPT).map(|index| (index / KEPT + 1, index % KEPT + 1))
}

fn frequencies_of(grid: &Grid) -> Frequencies {
    // Along each row, then along each column of what that gives.
    let mut rows = [[0; HIGHEST]; GRID];
    for (cells, row) in grid.iter().zip(&mut rows) {
        for (frequency, sum) in (1..).zip(row) {
            *sum = (0..)
                .zip(cells)
                .map(|(cell, luma)| luma * cosine(cell, frequency))
                .sum();
        }
    }
    let mut frequencies = [[0; HIGHEST]; HIGHEST];
    for (down, sums) in (1..).zip(&mut frequencies) {
        for (across, sum) in sums.iter_mut().enumerate() {
            *sum = (0..)
                .zip(&rows)
                .map(|(cell, row)| row[across] * cosine(cell, down))
                .sum();
        }
    }
    frequencies
}

/// The bits of `grid`, unless there is too little in it to tell it from another.
fn look(grid: &Grid) -> Option<Look> {
    let all = frequencies_of(grid);
    let symmetry = Symmetry::of(&all);
    let mut frequencies = [0; KEPT * KEPT];
    for (place, frequency) in kept().zip(&mut frequencies) {
        let (down, across) = symmetry.stand_in(place);
        *frequency = all[down - 1][across - 1];
    }
    let median = middle(frequencies);
    // The mean over the cells of a product of two cosines, in parts of which a
    // level has 1,024.
    const SCALE: u32 = 2 * COSINE_BITS + 2 * GRID.ilog2() + 8 - 10;
    if middle(frequencies.map(|sum| (sum - median).abs())) >> SCALE < CONTRAST_MIN {
        return None;
    }
    let mut bits = [0; LOOK_BYTES];
    for (index, &sum) in frequencies.iter().enumerate() {
        if sum > median {
            bits[index / 8] |= 1 << (index % 8);
        }
    }
    Some(bits)
}

impl ImageHash {
    /// The hash of a picture, given as its grid and, when it has borders, as
    /// that of what is within; nothing when there is too little in either to
    /// tell it from another.
    pub(crate) fn of(whole: &Grid, within: Option<&Grid>) -> Option<Self> {
        let whole = look(whole);
        let within = within.map_or(whole, look);
        Some(Self {
            whole: whole.or(within)?,
            within: within.or(whole)?,
        })
    }

    /// The hash [`ImageHash::to_bytes`] gave.
    pub(crate) fn from_bytes(bytes: [u8; HASH_BYTES]) -> Self {
        let mut looks = [[0; LOOK_BYTES]; 2];
        looks.as_flattened_mut().copy_from_slice(&bytes);
        let [whole, within] = looks;
        Self { whole, within }
    }

    /// How long [`ImageHash::to_kept`] is.
    pub const KEPT_BYTES: usize = 1 + HASH_BYTES;

    /// The hash as it is kept, with its version.
    pub fn to_kept(self) -> [u8; Self::KEPT_BYTES] {
        let mut kept = [HASH_VERSION; Self::KEPT_BYTES];
        kept[1..].copy_from_slice(&self.to_bytes());
        kept
    }

    /// The hash [`ImageHash::to_kept`] gave, or none when it was of another
    /// version, whose hashes match none of this one.
    pub fn from_kept(kept: &[u8]) -> Option<Self> {
        let (&version, hash) = kept.split_first()?;
        let hash = hash.try_into().ok()?;
        (version == HASH_VERSION).then(|| Self::from_bytes(hash))
    }

    pub(crate) fn to_bytes(self) -> [u8; HASH_BYTES] {
        let mut bytes = [0; HASH_BYTES];
        bytes.copy_from_slice([self.whole, self.within].as_flattened());
        bytes
    }

    /// How many bits of the two hashes differ, with or without their borders,
    /// whichever are the closest.
    pub fn distance(self, other: Self) -> u32 {
        let apart = |one: Look, two: Look| -> u32 {
            let bytes = one.into_iter().zip(two);
            bytes.map(|(one, two)| (one ^ two).count_ones()).sum()
        };
        apart(self.whole, other.whole)
            .min(apart(self.within, other.within))
            .min(apart(self.whole, other.within))
            .min(apart(self.within, other.whole))
    }

    /// Whether the two are likely of copies of one picture.
    pub fn is_copy_of(self, other: Self) -> bool {
        self.distance(other) <= COPY_BITS_MAX
    }

    /// The pieces of the hash, each once, for whoever has to find copies by
    /// equality.
    pub fn bands(self) -> Vec<Band> {
        let mut bands = Vec::new();
        for look in [self.whole, self.within] {
            let (pieces, _) = look.as_chunks::<{ BAND_BITS / 8 }>();
            for (index, piece) in (0..).zip(pieces) {
                let place = u32::from(HASH_VERSION) << 8 | index;
                let band = Band(place << BAND_BITS | u32::from(u16::from_le_bytes(*piece)));
                if !bands.contains(&band) {
                    bands.push(band);
                }
            }
        }
        bands
    }
}

/// One piece of an [`ImageHash`] with its place in it and the version of the
/// hash: two that are equal say the same of two pictures.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Band(u32);

impl std::fmt::Debug for Band {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Band(..)")
    }
}

impl Band {
    /// The number that stands for the band.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// The lower of the two values in the middle.
fn middle(mut values: [i64; KEPT * KEPT]) -> i64 {
    *values.select_nth_unstable(KEPT * KEPT / 2 - 1).1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hash_that_is_kept_is_read_in_its_version_alone() {
        let hash = ImageHash::from_bytes(std::array::from_fn(|at| u8::try_from(at).expect("few")));
        let mut kept = hash.to_kept();
        assert_eq!(ImageHash::from_kept(&kept), Some(hash));
        assert_eq!(ImageHash::from_kept(&kept[1..]), None);
        assert_eq!(ImageHash::from_kept(&[]), None);
        kept[0] += 1;
        assert_eq!(ImageHash::from_kept(&kept), None);
    }

    #[test]
    fn the_cosines_are_those_of_the_angles_they_stand_for() {
        for frequency in 0..=KEPT {
            for cell in 0..GRID {
                #[expect(clippy::cast_precision_loss, reason = "small numbers")]
                let (turn, sides) = (((2 * cell + 1) * frequency) as f64, (2 * GRID) as f64);
                let exact = (turn / sides * std::f64::consts::PI).cos();
                #[expect(clippy::cast_possible_truncation, reason = "at most 1 << 14")]
                let rounded = (exact * f64::from(1 << COSINE_BITS)).round() as i64;
                let found = cosine(cell, frequency);
                assert!((found - rounded).abs() <= 1, "{cell} {frequency}: {found}");
            }
        }
    }
}
