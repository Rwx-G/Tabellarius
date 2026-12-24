//! What the hash finds again and what it takes for another picture, measured
//! on pictures made up here: textures, gradients, shapes and pages of text,
//! a quarter each.

use std::io::Cursor;
use std::num::NonZero;

use image::codecs::jpeg::JpegEncoder;
use image::imageops::{FilterType, crop_imm, flip_horizontal, flip_vertical, resize, rotate180};
use image::{DynamicImage, ImageFormat, Rgb, RgbImage, Rgba, RgbaImage};
use tabellarius_types::limits::{
    IMAGE_FILE_MAX_BYTES, IMAGE_PIXELS_MAX, IMAGE_SIDE_MAX, IMAGE_SIDE_MIN,
};

use crate::hash::{COPY_BITS_MAX, GRID, HASH_BYTES, ImageHash};
use crate::picture::{Seen, look_at};

/// A generator of numbers (SplitMix64): the same pictures at every run.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    /// A number from `from` to `to`, `to` left out.
    fn within(&mut self, from: u32, to: u32) -> u32 {
        from + u32::try_from(self.next() % u64::from(to - from)).expect("32 bits")
    }

    fn unit(&mut self) -> f32 {
        f32::from(u16::try_from(self.next() >> 48).expect("16 bits")) / 65_536.0
    }

    fn color(&mut self) -> [f32; 3] {
        [(); 3].map(|()| self.unit() * 255.0)
    }
}

fn pixel(color: [f32; 3]) -> Rgb<u8> {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a level of a color, cut to its range"
    )]
    Rgb(color.map(|level| level.clamp(0.0, 255.0) as u8))
}

fn mixed(one: [f32; 3], two: [f32; 3], share: f32) -> [f32; 3] {
    std::array::from_fn(|channel| one[channel] + (two[channel] - one[channel]) * share)
}

#[expect(clippy::cast_precision_loss, reason = "a side of some hundred pixels")]
fn share(at: u32, of: u32) -> f32 {
    at as f32 / of as f32
}

/// The picture number `number`, of the four kinds in turn.
fn picture(number: u64) -> RgbImage {
    let mut random = Random(number);
    let (width, height) = (random.within(160, 640), random.within(160, 640));
    match number % 4 {
        0 => texture(&mut random, width, height),
        1 => gradients(&mut random, width, height),
        2 => shapes(&mut random, width, height),
        _ => text(&mut random, width, height),
    }
}

/// Clouds of four sizes over each other, all as strong, as the detail of a
/// photograph is in each octave of its frequencies.
fn texture(random: &mut Random, width: u32, height: u32) -> RgbImage {
    const POINTS: usize = 50;
    let (dark, light) = (random.color(), random.color());
    let layers = [4.0, 8.0, 16.0, 32.0].map(|scale: f32| {
        let points: Vec<_> = (0..POINTS * POINTS).map(|_| random.unit()).collect();
        (scale + random.unit() * scale / 2.0, points)
    });
    RgbImage::from_fn(width, height, |x, y| {
        let mut level = 0.0;
        for (scale, points) in &layers {
            let (across, down) = (share(x, width) * scale, share(y, height) * scale);
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "less than the points of a side"
            )]
            let (column, row) = (across as usize, down as usize);
            let at = |down: usize, across: usize| points[(row + down) * POINTS + column + across];
            let (right, below) = (across.fract(), down.fract());
            let above = at(0, 0) + (at(0, 1) - at(0, 0)) * right;
            let under = at(1, 0) + (at(1, 1) - at(1, 0)) * right;
            level += above + (under - above) * below;
        }
        // Four together are seldom near their ends.
        pixel(mixed(dark, light, level / 2.0 - 0.5))
    })
}

/// Lights of several colors, each from a place of its own.
fn gradients(random: &mut Random, width: u32, height: u32) -> RgbImage {
    let lights: Vec<_> = (0..random.within(3, 7))
        .map(|_| {
            let place = (random.unit(), random.unit());
            (place, random.unit() * 0.4 + 0.1, random.color())
        })
        .collect();
    let ground = random.color();
    RgbImage::from_fn(width, height, |x, y| {
        let mut color = ground;
        for ((across, down), reach, light) in &lights {
            let (right, below) = (share(x, width) - across, share(y, height) - down);
            let near = (-(right * right + below * below) / (reach * reach)).exp();
            color = mixed(color, *light, near);
        }
        pixel(color)
    })
}

fn shapes(random: &mut Random, width: u32, height: u32) -> RgbImage {
    let mut drawn = RgbImage::from_pixel(width, height, pixel(random.color()));
    for _ in 0..random.within(5, 14) {
        let (left, top) = (random.within(0, width), random.within(0, height));
        let (across, down) = (
            random.within(width / 12, width / 2),
            random.within(height / 12, height / 2),
        );
        let (color, round) = (pixel(random.color()), random.next().is_multiple_of(2));
        for y in top..(top + down).min(height) {
            for x in left..(left + across).min(width) {
                let (right, below) = (share(x - left, across) - 0.5, share(y - top, down) - 0.5);
                if !round || right * right + below * below < 0.25 {
                    drawn.put_pixel(x, y, color);
                }
            }
        }
    }
    drawn
}

/// A page: a title, lines of words, some of them in a color, and a button.
fn text(random: &mut Random, width: u32, height: u32) -> RgbImage {
    let mut drawn = RgbImage::from_pixel(width, height, Rgb([250; 3]));
    let margin = random.within(8, width / 8 + 9);
    let mut top = random.within(6, height / 6);
    while top + 12 < height {
        let size = if random.next().is_multiple_of(5) {
            20
        } else {
            8
        };
        let right = random.within(width / 3, width - margin);
        line(random, &mut drawn, (margin, top), right, size);
        top += size + random.within(4, 24);
    }
    let (left, top) = (
        random.within(0, width / 2),
        random.within(0, height * 3 / 4),
    );
    let color = pixel(random.color());
    for y in top..top + height / 8 {
        for x in left..left + width / 3 {
            drawn.put_pixel(x, y, color);
        }
    }
    drawn
}

/// Words of signs made up of dots, from `start` to the column `end`.
fn line(random: &mut Random, page: &mut RgbImage, start: (u32, u32), end: u32, size: u32) {
    let ink = Rgb([u8::try_from(random.within(0, 90)).expect("a level"); 3]);
    let mut left = start.0;
    while left + size < end {
        if !random.next().is_multiple_of(6) {
            let sign = random.next();
            for y in 0..size {
                for x in 0..size * 3 / 4 {
                    let dot = y * 8 / size * 8 + x * 8 / size;
                    if sign >> dot & 1 == 1 && start.1 + y < page.height() {
                        page.put_pixel(left + x, start.1 + y, ink);
                    }
                }
            }
        }
        left += size;
    }
}

fn png(picture: &RgbImage) -> Vec<u8> {
    let mut file = Cursor::new(Vec::new());
    picture
        .write_to(&mut file, ImageFormat::Png)
        .expect("encoded");
    file.into_inner()
}

fn jpeg(picture: &RgbImage, quality: u8) -> Vec<u8> {
    let mut file = Vec::new();
    JpegEncoder::new_with_quality(&mut file, quality)
        .encode_image(picture)
        .expect("encoded");
    file
}

fn scaled(picture: &RgbImage, times: u32, over: u32, filter: FilterType) -> RgbImage {
    let (width, height) = picture.dimensions();
    resize(picture, width * times / over, height * times / over, filter)
}

/// The copies of a picture a sender may make, by what was done to each.
fn copies(picture: &RgbImage, random: &mut Random) -> Vec<(&'static str, Vec<u8>)> {
    let noisy = {
        let mut noisy = picture.clone();
        for sample in noisy.iter_mut() {
            let noise = i16::try_from(random.within(0, 25)).expect("small") - 12;
            *sample = u8::try_from((i16::from(*sample) + noise).clamp(0, 255)).expect("a level");
        }
        noisy
    };
    let brighter = {
        let mut brighter = picture.clone();
        for sample in brighter.iter_mut() {
            *sample = sample.saturating_add(sample.div_ceil(10) + 6);
        }
        brighter
    };
    let another_line = {
        let mut changed = picture.clone();
        let (width, height) = changed.dimensions();
        let top = random.within(0, height - 12);
        for y in top..top + 12 {
            for x in 0..width {
                changed.put_pixel(x, y, Rgb([250; 3]));
            }
        }
        line(random, &mut changed, (4, top + 2), width - 4, 8);
        changed
    };
    vec![
        ("JPEG 90", jpeg(picture, 90)),
        ("JPEG 50", jpeg(picture, 50)),
        ("half", png(&scaled(picture, 1, 2, FilterType::Triangle))),
        (
            "half, JPEG",
            jpeg(&scaled(picture, 1, 2, FilterType::Nearest), 60),
        ),
        (
            "one and a half",
            png(&scaled(picture, 3, 2, FilterType::CatmullRom)),
        ),
        ("noise", png(&noisy)),
        ("brighter", png(&brighter)),
        ("another line", png(&another_line)),
    ]
}

fn hash(file: &[u8]) -> Option<ImageHash> {
    match look_at(file) {
        Seen::Hash(hash) => Some(hash),
        Seen::Plain | Seen::Faint => None,
        refused => panic!("{refused:?}"),
    }
}

/// `work` for each number below `count`, on every processor.
fn for_each<T: Send>(count: u64, work: impl Fn(u64) -> T + Sync) -> Vec<T> {
    let threads = std::thread::available_parallelism().map_or(1, NonZero::get) as u64;
    let work = &work;
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..threads)
            .map(|first| {
                let numbers = (first..count).step_by(threads as usize);
                scope.spawn(move || numbers.map(work).collect::<Vec<_>>())
            })
            .collect();
        let results = threads
            .into_iter()
            .flat_map(|thread| thread.join().expect("done"));
        results.collect()
    })
}

fn share_a_band(one: ImageHash, two: ImageHash) -> bool {
    one.bands().iter().any(|band| two.bands().contains(band))
}

/// Given as many different pictures, at most one pair in 100,000 passes for
/// copies.
#[test]
fn different_pictures_are_not_taken_for_copies() {
    const PICTURES: u64 = 2_000;
    // One in four of these is a gradient, most of which are plain.
    let hashed = for_each(PICTURES * 3 / 2, |number| {
        (number % 4, hash(&png(&picture(number))))
    });
    let mut plain = [0; 4];
    for (kind, _) in hashed.iter().filter(|(_, hash)| hash.is_none()) {
        plain[usize::try_from(*kind).expect("small")] += 1;
    }
    println!("plain textures, gradients, shapes and texts: {plain:?}");
    let hashes: Vec<ImageHash> = hashed.into_iter().filter_map(|(_, hash)| hash).collect();
    assert!(hashes.len() as u64 >= PICTURES, "{}", hashes.len());
    let (mut pairs, mut taken, mut banded, mut nearest) = (0_u64, 0_u64, 0_u64, u32::MAX);
    let mut near = [0_u64; HASH_BYTES * 4 + 1];
    for (index, one) in hashes.iter().enumerate() {
        for two in &hashes[..index] {
            let distance = one.distance(*two);
            near[distance as usize] += 1;
            nearest = nearest.min(distance);
            pairs += 1;
            taken += u64::from(one.is_copy_of(*two));
            banded += u64::from(share_a_band(*one, *two));
        }
    }
    let first: Vec<_> = near.iter().take(100).collect();
    println!(
        "{pairs} pairs: {taken} within {COPY_BITS_MAX} bits, the nearest {nearest}; {banded} with a band in common\n{first:?}"
    );
    assert!(taken * 100_000 <= pairs, "{taken} of {pairs} pairs");
}

/// Given copies of pictures, at least 95 in 100 are known again, whatever was
/// done to them.
#[test]
fn copies_of_a_picture_are_known_again() {
    const PICTURES: u64 = 400;
    let made = for_each(PICTURES, |number| {
        let original = picture(number);
        let Some(first) = hash(&png(&original)) else {
            return Vec::new();
        };
        copies(&original, &mut Random(!number))
            .into_iter()
            .map(|(how, copy)| {
                let copy = hash(&copy);
                let distance = copy.map_or(u32::MAX, |copy| first.distance(copy));
                let banded = copy.is_some_and(|copy| share_a_band(first, copy));
                (number % 4, how, distance, banded)
            })
            .collect()
    });
    let made: Vec<_> = made.into_iter().flatten().collect();
    assert!(made.len() as u64 > PICTURES * 4, "too few are not plain");
    let mut kinds: Vec<&str> = made.iter().map(|&(_, how, ..)| how).collect();
    kinds.sort_unstable();
    kinds.dedup();
    for how in kinds {
        let mut distances: Vec<_> = made.iter().filter(|copy| copy.1 == how).collect();
        distances.sort_unstable_by_key(|copy| copy.2);
        let count = distances.len();
        let known = distances
            .iter()
            .filter(|copy| copy.2 <= COPY_BITS_MAX)
            .count();
        let banded = distances.iter().filter(|copy| copy.3).count();
        println!(
            "{how}: {known} of {count} known, {banded} by a band; median {}, 95 in 100 {}, farthest {}",
            distances[count / 2].2,
            distances[count * 95 / 100].2,
            distances[count - 1].2
        );
        assert!(known * 100 >= count * 95, "{how}: {known} of {count}");
    }
}

/// A picture with colors, transparent parts and a border.
fn golden() -> RgbaImage {
    RgbaImage::from_fn(97, 61, |x, y| {
        let level = |part: u32| u8::try_from(part % 256).expect("a level");
        if x < 5 || y > 54 {
            Rgba([10, 20, 30, 255])
        } else if x > 60 && y < 20 {
            Rgba([230, 20, 20, 255])
        } else if x < 40 && y > 30 {
            Rgba([20, 20, 230, 255])
        } else if (x / 7 + y / 5) % 3 == 0 {
            Rgba([0, 0, 0, level(x * 2)])
        } else {
            Rgba([90, level(y * 4), 60, 200])
        }
    })
}

/// The hash of one picture as the first version has it, and what its bands
/// start with. Another one here means that a store of them matches nothing any
/// more: the version has to move with it.
#[test]
fn a_picture_keeps_its_hash() {
    let mut file = Cursor::new(Vec::new());
    golden()
        .write_to(&mut file, ImageFormat::Png)
        .expect("encoded");
    let hash = hash(file.get_ref()).expect("a hash");
    let text: String = hash
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        text,
        "0380fbc7dc3bb3c78003f3c3ac91d78077c0aef81c7e0c45f382dc55d1aba837639e88f71463a39f03ff88b7d503f701fe001cf8c30fe30710ff00fe23dc5548"
    );
    let first = hash.bands()[0].get();
    assert_eq!(format!("{first:08x}"), "01008003");
}

/// Of a pattern that gets weaker, the hash is there down to a known strength.
#[test]
fn a_picture_is_faint_below_a_known_contrast() {
    let mut random = Random(7);
    let pattern: Vec<i64> = (0..GRID * GRID)
        .map(|_| i64::from(random.within(0, 60_000)))
        .collect();
    let weakest = (1..=1_000).find(|strength| {
        let grid = std::array::from_fn(|down| {
            std::array::from_fn(|across| pattern[down * GRID + across] * strength / 1_000)
        });
        ImageHash::of(&grid, None).is_some()
    });
    assert_eq!(weakest, Some(85));
}

#[test]
fn copies_are_as_many_bits_apart_as_was_measured_and_no_more() {
    let one = ImageHash::from_bytes([0; HASH_BYTES]);
    let apart = |bits: usize| {
        let look: Vec<u8> = (0..HASH_BYTES / 2)
            .map(|byte| {
                (0..8)
                    .map(|bit| u8::from(byte * 8 + bit < bits) << bit)
                    .sum()
            })
            .collect();
        ImageHash::from_bytes(look.repeat(2).try_into().expect("two looks"))
    };
    for bits in 0..=HASH_BYTES * 4 {
        assert_eq!(one.distance(apart(bits)) as usize, bits);
    }
    assert!(one.is_copy_of(apart(56)) && !one.is_copy_of(apart(57)));
}

/// Either look of one may be either look of the other: the border may be on one
/// of them alone.
#[test]
fn a_look_with_its_border_is_compared_with_one_without() {
    let hash = |whole: u8, within: u8| {
        let looks = [[whole; HASH_BYTES / 2], [within; HASH_BYTES / 2]];
        ImageHash::from_bytes(looks.as_flattened().try_into().expect("two looks"))
    };
    let one = hash(0x00, 0xff);
    for other in [
        hash(0x00, 0x0f),
        hash(0x0f, 0x00),
        hash(0xff, 0x0f),
        hash(0x0f, 0xff),
    ] {
        assert_eq!(one.distance(other), 0, "{:?}", other.to_bytes());
    }
    assert_eq!(one.distance(hash(0x0f, 0xf0)), 128);
}

/// One picture as other programs write it, in each kind of file, the first frame
/// of an animation included: the hash is that of what it shows.
#[test]
fn each_kind_of_file_has_the_hash_of_its_picture() {
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/pictures/small");
    let files = std::fs::read_dir(directory).expect("the pictures");
    let hashes: Vec<_> = files
        .map(|file| {
            let path = file.expect("a file").path();
            let found = hash(&std::fs::read(&path).expect("read")).expect("a hash");
            (path, found)
        })
        .collect();
    let (_, one) = &hashes[0];
    for (path, other) in &hashes {
        assert!(one.is_copy_of(*other), "{}", path.display());
    }
}

/// The picture of the check at the start tells a working child from one that
/// is not.
#[test]
fn the_picture_of_the_check_has_a_hash() {
    assert!(hash(include_bytes!("../data/check.png")).is_some());
}

#[test]
fn a_picture_with_nothing_in_it_is_plain() {
    let smallest = IMAGE_SIDE_MIN;
    for (width, height) in [(1, 1), (600, smallest - 1), (smallest - 1, 600)] {
        assert_eq!(
            look_at(&png(&scaled_to(width, height))),
            Seen::Plain,
            "{width}x{height}"
        );
    }
    assert!(matches!(
        look_at(&png(&scaled_to(smallest, smallest))),
        Seen::Hash(_)
    ));
    // Enough pixels, and nothing for a hash in them.
    let light = RgbImage::from_fn(300, 200, |x, _| {
        Rgb([u8::try_from(x / 2).expect("a level"); 3])
    });
    assert_eq!(look_at(&png(&light)), Seen::Faint);
    for level in [0, 128, 255] {
        let blank = RgbImage::from_pixel(300, 100, Rgb([level; 3]));
        assert_eq!(look_at(&png(&blank)), Seen::Plain);
        assert_eq!(look_at(&jpeg(&blank, 30)), Seen::Plain);
    }
    // Hidden by its transparency, whatever its colors are.
    let hidden = RgbaImage::from_fn(200, 200, |x, y| {
        let level = u8::try_from((x * y) % 256).expect("a level");
        Rgba([level, level, level, 0])
    });
    let mut file = Cursor::new(Vec::new());
    hidden
        .write_to(&mut file, ImageFormat::Png)
        .expect("encoded");
    assert_eq!(look_at(file.get_ref()), Seen::Plain);
}

fn scaled_to(width: u32, height: u32) -> RgbImage {
    resize(&picture(2), width, height, FilterType::Triangle)
}

/// The same pixels in each form a decoder may give them.
#[test]
fn the_form_of_the_pixels_changes_nothing() {
    let original = DynamicImage::ImageRgb8(picture(2)).to_luma8();
    let original = DynamicImage::ImageLuma8(original);
    let file = |picture: &DynamicImage, format| {
        let mut file = Cursor::new(Vec::new());
        picture.write_to(&mut file, format).expect("encoded");
        file.into_inner()
    };
    let expected = hash(&file(&original, ImageFormat::Png)).expect("a hash");
    for other in [
        DynamicImage::ImageLumaA8(original.to_luma_alpha8()),
        DynamicImage::ImageRgb8(original.to_rgb8()),
        DynamicImage::ImageRgba8(original.to_rgba8()),
        DynamicImage::ImageLuma16(original.to_luma16()),
        DynamicImage::ImageLumaA16(original.to_luma_alpha16()),
        DynamicImage::ImageRgb16(original.to_rgb16()),
        DynamicImage::ImageRgba16(original.to_rgba16()),
    ] {
        let found = hash(&file(&other, ImageFormat::Png)).expect("a hash");
        assert!(found.distance(expected) <= 2, "{:?}", other.color());
    }
    for format in [ImageFormat::Gif, ImageFormat::WebP] {
        let color = DynamicImage::ImageRgba8(original.to_rgba8());
        let found = hash(&file(&color, format)).expect("a hash");
        assert!(found.is_copy_of(expected), "{format:?}");
    }
}

#[test]
fn what_is_no_picture_or_too_large_a_one_is_refused() {
    let whole = png(&picture(1));
    for damaged in [
        &b""[..],
        b"GIF89a",
        b"not a picture",
        &whole[..whole.len() / 2],
    ] {
        assert_eq!(look_at(damaged), Seen::Undecodable);
    }
    let side = IMAGE_SIDE_MAX + 1;
    let long = RgbImage::from_pixel(side, IMAGE_SIDE_MIN, Rgb([9; 3]));
    assert_eq!(look_at(&png(&long)), Seen::TooLarge);
    // The header of a picture of `side` squared, and nothing behind it.
    let side = u32::try_from(IMAGE_PIXELS_MAX.isqrt()).expect("a side") + 1;
    let mut bomb = png(&scaled_to(64, 64));
    bomb[16..20].copy_from_slice(&side.to_be_bytes());
    bomb[20..24].copy_from_slice(&side.to_be_bytes());
    let checksum = checksum(&bomb[12..29]);
    bomb[29..33].copy_from_slice(&checksum.to_be_bytes());
    assert_eq!(look_at(&bomb), Seen::TooLarge);
}

/// The checksum of a chunk of a PNG.
fn checksum(chunk: &[u8]) -> u32 {
    !chunk.iter().fold(!0, |checksum, &byte| {
        (0..8).fold(checksum ^ u32::from(byte), |checksum, _| {
            (checksum >> 1) ^ (0xedb8_8320 * (checksum & 1))
        })
    })
}

/// `one` with `two` on its right.
fn beside(one: &RgbImage, two: &RgbImage) -> RgbImage {
    let (width, height) = one.dimensions();
    RgbImage::from_fn(width * 2, height, |x, y| match x.checked_sub(width) {
        None => *one.get_pixel(x, y),
        Some(x) => *two.get_pixel(x, y),
    })
}

/// `picture` in white, each side that many pixels wide: left, top, right and
/// bottom.
fn framed(picture: &RgbImage, [left, top, right, bottom]: [u32; 4]) -> RgbImage {
    let (width, height) = picture.dimensions();
    RgbImage::from_fn(width + left + right, height + top + bottom, |x, y| {
        let within = x.checked_sub(left).zip(y.checked_sub(top));
        let within = within.and_then(|(x, y)| picture.get_pixel_checked(x, y));
        *within.unwrap_or(&Rgb([255; 3]))
    })
}

fn decoded(file: &[u8]) -> RgbImage {
    image::load_from_memory(file).expect("decoded").to_rgb8()
}

type Change = fn(&RgbImage) -> RgbImage;

/// What a sender may do to a picture so that it is not known again: what was
/// done, to which picture it is compared, how many in 100 have to be known, and
/// how many to share a band.
const CHANGES: [(&str, Change, Change, usize, usize); 13] = [
    (
        "JPEG 50",
        |p| decoded(&jpeg(p, 50)),
        RgbImage::clone,
        95,
        95,
    ),
    (
        "a border of 2 %",
        |p| framed(p, sides(p, 50)),
        RgbImage::clone,
        95,
        95,
    ),
    (
        "a border of 5 %",
        |p| framed(p, sides(p, 20)),
        RgbImage::clone,
        95,
        95,
    ),
    (
        "a border of 5 %, JPEG 50",
        |p| decoded(&jpeg(&framed(p, sides(p, 20)), 50)),
        RgbImage::clone,
        80,
        80,
    ),
    (
        "a strip of 5 % on the left",
        |p| framed(p, [p.width() / 20, 0, 0, 0]),
        RgbImage::clone,
        95,
        95,
    ),
    (
        "a strip of 10 % below",
        |p| framed(p, [0, 0, 0, p.height() / 10]),
        RgbImage::clone,
        95,
        95,
    ),
    (
        "3 % cut off on the left",
        |p| cut(p, 3),
        RgbImage::clone,
        95,
        85,
    ),
    (
        "beside its mirror image",
        |p| beside(p, &flip_horizontal(p)),
        RgbImage::clone,
        85,
        85,
    ),
    (
        "beside its mirror image, JPEG 50",
        |p| decoded(&jpeg(&mirrored(p), 50)),
        mirrored,
        85,
        85,
    ),
    (
        "above its mirror image, JPEG 50",
        |p| decoded(&jpeg(&reflected(p), 50)),
        reflected,
        85,
        85,
    ),
    (
        "beside its half turn, JPEG 50",
        |p| decoded(&jpeg(&turned(p), 50)),
        turned,
        85,
        85,
    ),
    // Nothing is claimed of these two.
    ("beside itself", |p| beside(p, p), RgbImage::clone, 0, 0),
    ("inverted", inverted, RgbImage::clone, 0, 0),
];

fn sides(picture: &RgbImage, part: u32) -> [u32; 4] {
    let (width, height) = picture.dimensions();
    [width / part, height / part, width / part, height / part]
}

fn cut(picture: &RgbImage, percent: u32) -> RgbImage {
    let (width, height) = picture.dimensions();
    let off = width * percent / 100;
    crop_imm(picture, off, 0, width - off, height).to_image()
}

fn mirrored(picture: &RgbImage) -> RgbImage {
    beside(picture, &flip_horizontal(picture))
}

fn reflected(picture: &RgbImage) -> RgbImage {
    let (width, height) = picture.dimensions();
    let below = flip_vertical(picture);
    RgbImage::from_fn(width, height * 2, |x, y| match y.checked_sub(height) {
        None => *picture.get_pixel(x, y),
        Some(y) => *below.get_pixel(x, y),
    })
}

fn turned(picture: &RgbImage) -> RgbImage {
    beside(picture, &rotate180(picture))
}

fn inverted(picture: &RgbImage) -> RgbImage {
    let mut picture = picture.clone();
    image::imageops::invert(&mut picture);
    picture
}

/// Given pictures a sender changed on purpose, those with a border or a mirror
/// image are known again; and no change makes one plain or faint.
#[test]
fn what_hides_a_picture_from_its_hash_is_known() {
    const PICTURES: u64 = 200;
    let found = for_each(PICTURES, |number| {
        let picture = picture(number);
        if hash(&png(&picture)).is_none() {
            return Vec::new();
        }
        CHANGES
            .iter()
            .map(|(_, change, to, ..)| {
                let changed = hash(&png(&change(&picture)));
                let (one, two) = hash(&png(&to(&picture))).zip(changed)?;
                let common = two
                    .bands()
                    .iter()
                    .filter(|band| one.bands().contains(band))
                    .count();
                Some((one.is_copy_of(two), common))
            })
            .collect()
    });
    let found: Vec<_> = found
        .into_iter()
        .filter(|found| !found.is_empty())
        .collect();
    let count = found.len();
    assert!(count > 100, "too few are looked at");
    for (index, (how, _, _, known_min, banded_min)) in CHANGES.iter().enumerate() {
        let of_this: Vec<_> = found.iter().filter_map(|found| found[index]).collect();
        let known = of_this.iter().filter(|(known, _)| *known).count();
        let banded = of_this.iter().filter(|(_, common)| *common > 0).count();
        let without = count - of_this.len();
        println!("{how}: {known} of {count} known, {banded} by a band; {without} without a hash");
        assert!(
            known * 100 >= count * known_min,
            "{how}: {known} of {count}"
        );
        assert!(
            banded * 100 >= count * banded_min,
            "{how}: {banded} of {count}"
        );
        assert!(without * 100 <= count * 2, "{how}: {without} of {count}");
    }
}

/// Pages of one template with another text are different pictures, and look the
/// same: what a layer may not rest on.
#[test]
fn pages_of_one_template_share_bands() {
    let page = |number| {
        let mut random = Random(number);
        let mut page = RgbImage::from_fn(600, 400, |x, y| {
            if y < 60 {
                Rgb([20, 40, 120])
            } else if (330..370).contains(&y) && (200..400).contains(&x) {
                Rgb([200, 40, 20])
            } else {
                Rgb([250; 3])
            }
        });
        for index in 0..10 {
            let end = random.within(350, 560);
            line(&mut random, &mut page, (40, 90 + index * 22), end, 8);
        }
        page
    };
    let hashes: Vec<_> = (0..200)
        .map(|number| hash(&png(&page(number))).expect("a hash"))
        .collect();
    let (mut pairs, mut taken, mut banded) = (0, 0, 0);
    for (index, one) in hashes.iter().enumerate() {
        for two in &hashes[..index] {
            pairs += 1;
            taken += u32::from(one.is_copy_of(*two));
            banded += u32::from(share_a_band(*one, *two));
        }
    }
    println!(
        "one template: {pairs} pairs, {taken} taken for copies, {banded} with a band in common"
    );
    assert!(taken * 100 <= pairs, "{taken} of {pairs}");
    // Should they stop to, the threat model says too much.
    assert!(banded * 10 > pairs, "{banded} of {pairs}");
}

/// Each bit of a look is in one band, and two bands with the same bits in
/// another place are two.
#[test]
fn every_bit_is_in_a_band_that_says_its_place() {
    let hash = |look: [u8; HASH_BYTES / 2]| {
        ImageHash::from_bytes([look, look].as_flattened().try_into().expect("two looks"))
    };
    let blank = hash([0; HASH_BYTES / 2]).bands();
    let mut places: Vec<_> = blank.iter().map(|band| band.get()).collect();
    places.sort_unstable();
    places.dedup();
    assert_eq!(places.len(), blank.len());
    for bit in 0..HASH_BYTES / 2 * 8 {
        let mut look = [0; HASH_BYTES / 2];
        look[bit / 8] = 1 << (bit % 8);
        let bands = hash(look).bands();
        let kept = bands.iter().filter(|band| blank.contains(band)).count();
        assert_eq!((bands.len(), kept), (blank.len(), blank.len() - 1), "{bit}");
    }
    // Of a picture with a border, those of both looks.
    let bordered = ImageHash::from_bytes(std::array::from_fn(|at| u8::try_from(at).expect("few")));
    assert_eq!(bordered.bands().len(), 2 * blank.len());
}

/// The memory a decoder may take is what the file leaves of that of the child:
/// the same picture is hashed as a short file, and refused as a long one.
#[test]
fn the_file_counts_in_the_memory_of_a_picture() {
    let mut file = {
        let picture = DynamicImage::ImageRgb8(scaled_to(1_920, 1_840)).to_rgba16();
        let mut file = Cursor::new(Vec::new());
        picture
            .write_to(&mut file, ImageFormat::Png)
            .expect("encoded");
        file.into_inner()
    };
    assert!(file.len() < IMAGE_FILE_MAX_BYTES / 4, "{}", file.len());
    assert!(matches!(look_at(&file), Seen::Hash(_)));
    // What follows the end of the picture is of the file too.
    file.resize(IMAGE_FILE_MAX_BYTES, 0);
    assert_eq!(look_at(&file), Seen::TooLarge);
}
