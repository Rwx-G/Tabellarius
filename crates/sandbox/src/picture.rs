//! A picture, from its file to its hash: what the role `image` does. It runs in
//! a child alone.

use std::io::Cursor;
use std::ops::Range;

use image::{ColorType, DynamicImage, ImageDecoder, ImageError, ImageReader, Limits};
use tabellarius_types::limits::{
    IMAGE_PIXELS_MAX, IMAGE_SIDE_MAX, IMAGE_SIDE_MIN, SANDBOX_CHILD_ANON_BYTES,
};

use crate::hash::{GRID, Grid, ImageHash};

/// How far from the level of a border its pixels may be on average, in levels of
/// luma, for the noise of an encoder.
const BORDER_NOISE_MAX: u64 = 3;

/// How many borders, one in the other, are looked through: a sender could give a
/// picture one for each of its lines.
const BORDERS_MAX: usize = 4;

/// The pixels along each side that have to be left within the borders.
const WITHIN_BORDERS_MIN: usize = 16;

/// What a child made of a picture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    /// Its hash.
    Hash(ImageHash),
    /// It is too small, or one color: an icon, a line, a blank.
    Plain,
    /// It has too little detail to be told from another, such as a gradient.
    Faint,
    /// It is damaged, or no picture of a format that is read.
    Undecodable,
    /// It takes more pixels or more memory than a child has for one.
    TooLarge,
}

/// Decodes the file `picture` and hashes what it shows: its first frame, on
/// white where it is transparent.
pub fn look_at(picture: &[u8]) -> Seen {
    match decode(picture) {
        Ok(Some(decoded)) => {
            let (whole, within) = grids_of(&decoded);
            let (within, without_hash) = match &within {
                Within::Picture => (None, Seen::Faint),
                Within::Borders(grid) => (Some(grid.as_ref()), Seen::Faint),
                Within::Nothing => (None, Seen::Plain),
            };
            ImageHash::of(&whole, within).map_or(without_hash, Seen::Hash)
        }
        Ok(None) => Seen::Plain,
        Err(ImageError::Limits(_)) => Seen::TooLarge,
        Err(_) => Seen::Undecodable,
    }
}

/// The picture, unless it is too small to be worth it.
fn decode(picture: &[u8]) -> Result<Option<DynamicImage>, ImageError> {
    let mut reader = ImageReader::new(Cursor::new(picture)).with_guessed_format()?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(IMAGE_SIDE_MAX);
    limits.max_image_height = Some(IMAGE_SIDE_MAX);
    // The file is in memory twice while a JPEG is decoded.
    let files = 2 * u64::try_from(picture.len()).unwrap_or(u64::MAX / 2);
    limits.max_alloc = Some(SANDBOX_CHILD_ANON_BYTES.saturating_sub(files));
    reader.limits(limits.clone());
    let mut decoder = reader.into_decoder()?;
    let (width, height) = decoder.dimensions();
    if width.min(height) < IMAGE_SIDE_MIN {
        return Ok(None);
    }
    if u64::from(width) * u64::from(height) > IMAGE_PIXELS_MAX {
        return Err(ImageError::Limits(image::error::LimitError::from_kind(
            image::error::LimitErrorKind::DimensionError,
        )));
    }
    // The decoders count what they take beside the picture, and not the picture.
    limits.reserve(decoder.total_bytes())?;
    decoder.set_limits(limits)?;
    DynamicImage::from_decoder(decoder).map(Some)
}

/// The luma of `picture` averaged over the cells of the hash, with what is
/// within its borders.
fn grids_of(picture: &DynamicImage) -> (Grid, Within) {
    let width = picture.width() as usize;
    let of_bytes = |channels| grids(picture.as_bytes(), width, channels, u64::from);
    match picture.color() {
        ColorType::L8 => of_bytes(1),
        ColorType::La8 => of_bytes(2),
        ColorType::Rgb8 => of_bytes(3),
        ColorType::Rgba8 => of_bytes(4),
        color => {
            // 16 bits a sample: the higher 8 are enough.
            let channels = usize::from(color.channel_count());
            let (samples, _) = picture.as_bytes().as_chunks::<2>();
            grids(samples, width, channels, |sample| {
                u64::from(u16::from_ne_bytes(sample) >> 8)
            })
        }
    }
}

/// What is within the uniform borders of a picture.
enum Within {
    /// All of it: it has none.
    Picture,
    /// Less, with its luma.
    Borders(Box<Grid>),
    /// Too little to look at: it is of one color, but for a few pixels.
    Nothing,
}

/// The pixels of a picture, in rows of `width` of `channels` samples.
struct Pixels<'a, S, L> {
    samples: &'a [S],
    width: usize,
    channels: usize,
    level: L,
}

impl<S: Copy, L: Fn(S) -> u64> Pixels<'_, S, L> {
    /// The luma of the pixels of `row` that are in the columns `across`.
    #[inline]
    fn row(&self, row: usize, across: &Range<usize>) -> impl Iterator<Item = u64> {
        let start = row * self.width;
        let samples = (start + across.start) * self.channels..(start + across.end) * self.channels;
        let pixels = self.samples[samples].chunks_exact(self.channels);
        pixels.map(|pixel| luma_of(pixel, &self.level))
    }

    /// Those of the rows `down` that are not of a uniform border above or below,
    /// seen over the columns `across`.
    fn rows_within(&self, down: &Range<usize>, across: &Range<usize>) -> Range<usize> {
        let width = across.len() as u64;
        let plain = |edge: usize| {
            let level = self.row(edge, across).sum::<u64>() / width;
            move |row: &usize| {
                let luma = self.row(*row, across);
                let away: u64 = luma.map(|luma| luma.abs_diff(level)).sum();
                away <= BORDER_NOISE_MAX * width
            }
        };
        let above = down.clone().take_while(plain(down.start)).count();
        let below = down.clone().rev().take_while(plain(down.end - 1)).count();
        within(down, above, below)
    }

    /// Those of the columns `across` that are not of a uniform border on the left
    /// or on the right, seen over the rows `down`.
    fn columns_within(&self, down: &Range<usize>, across: &Range<usize>) -> Range<usize> {
        let height = down.len() as u64;
        let level = |column: usize| {
            let column = column..column + 1;
            let rows = down.clone().flat_map(|row| self.row(row, &column));
            rows.sum::<u64>() / height
        };
        let (left, right) = (level(across.start), level(across.end - 1));
        // Row by row, as the picture is in memory.
        let mut away = vec![(0_u64, 0_u64); across.len()];
        for row in down.clone() {
            for (away, luma) in away.iter_mut().zip(self.row(row, across)) {
                away.0 += luma.abs_diff(left);
                away.1 += luma.abs_diff(right);
            }
        }
        let most = BORDER_NOISE_MAX * height;
        let left = away.iter().take_while(|(left, _)| *left <= most).count();
        let right = away
            .iter()
            .rev()
            .take_while(|(_, right)| *right <= most)
            .count();
        within(across, left, right)
    }

    /// The rows and the columns within the borders, one in the other; nothing
    /// when too little is left.
    fn within_borders(&self) -> Option<(Range<usize>, Range<usize>)> {
        let height = self.samples.len() / (self.width * self.channels);
        let (mut down, mut across) = (0..height, 0..self.width);
        for _ in 0..BORDERS_MAX {
            let before = (down.clone(), across.clone());
            down = self.rows_within(&down, &across);
            if down.len() < WITHIN_BORDERS_MIN {
                return None;
            }
            across = self.columns_within(&down, &across);
            if across.len() < WITHIN_BORDERS_MIN {
                return None;
            }
            if before == (down.clone(), across.clone()) {
                break;
            }
        }
        Some((down, across))
    }

    /// The luma of the rows `down` and the columns `across`, averaged over the
    /// cells of the hash.
    ///
    /// A pixel is [`GRID`] units wide and a cell as many as there are pixels in
    /// a row, so the sides of both fall on whole units and nothing is rounded
    /// before the end.
    fn averaged(&self, down: &Range<usize>, across: &Range<usize>) -> Grid {
        let mut sums = [[0_u64; GRID]; GRID];
        let mut rows = Parts::new(down.len());
        for row in down.clone() {
            let mut cells = [0_u64; GRID];
            let mut columns = Parts::new(across.len());
            for luma in self.row(row, across) {
                columns.next(|cell, units| cells[cell] += luma * units);
            }
            rows.next(|cell, units| {
                for (sum, luma) in sums[cell].iter_mut().zip(cells) {
                    *sum += luma * units;
                }
            });
        }
        let units = (down.len() * across.len()) as u64;
        #[expect(clippy::cast_possible_wrap, reason = "at most 256 times 255")]
        sums.map(|row| row.map(|sum| ((sum << 8) / units) as i64))
    }
}

/// `all` without its first `before` and its last `after`, which may be the same
/// ones.
fn within(all: &Range<usize>, before: usize, after: usize) -> Range<usize> {
    let start = all.start + before;
    start..(all.end - after).max(start)
}

/// [`grids_of`] the picture in `samples`, whose rows have `width` pixels of
/// `channels` samples.
#[inline]
fn grids<S: Copy>(
    samples: &[S],
    width: usize,
    channels: usize,
    level: impl Fn(S) -> u64,
) -> (Grid, Within) {
    let pixels = Pixels {
        samples,
        width,
        channels,
        level,
    };
    let (all_down, all_across) = (0..samples.len() / (width * channels), 0..width);
    let whole = pixels.averaged(&all_down, &all_across);
    let within = match pixels.within_borders() {
        None => Within::Nothing,
        Some((down, across)) if (&down, &across) == (&all_down, &all_across) => Within::Picture,
        Some((down, across)) => Within::Borders(Box::new(pixels.averaged(&down, &across))),
    };
    (whole, within)
}

/// Pieces of [`GRID`] units laid one after the other over cells of `length`
/// units, and how much of each piece is in which cell.
struct Parts {
    length: usize,
    /// Where the next piece starts: its cell, and the units left in it.
    cell: usize,
    left: usize,
}

impl Parts {
    const fn new(length: usize) -> Self {
        Self {
            length,
            cell: 0,
            left: length,
        }
    }

    /// Calls `part` with each cell the next piece is in, and with how much of
    /// it is there.
    #[inline]
    fn next(&mut self, mut part: impl FnMut(usize, u64)) {
        let mut piece = GRID;
        while piece > 0 {
            let here = piece.min(self.left);
            part(self.cell, here as u64);
            piece -= here;
            self.left -= here;
            if self.left == 0 {
                self.cell += 1;
                self.left = self.length;
            }
        }
    }
}

/// The luma of a pixel (ITU-R BT.601), on white where it is transparent.
#[inline]
fn luma_of<S: Copy>(pixel: &[S], level: impl Fn(S) -> u64) -> u64 {
    const OPAQUE: u64 = 255;
    let of_colors =
        |red, green, blue| (77 * level(red) + 150 * level(green) + 29 * level(blue) + 128) >> 8;
    let on_white = |luma, alpha| (luma * alpha + OPAQUE * (OPAQUE - alpha) + OPAQUE / 2) / OPAQUE;
    match *pixel {
        [gray] => level(gray),
        [gray, alpha] => on_white(level(gray), level(alpha)),
        [red, green, blue] => of_colors(red, green, blue),
        [red, green, blue, alpha] => on_white(of_colors(red, green, blue), level(alpha)),
        _ => 0,
    }
}
