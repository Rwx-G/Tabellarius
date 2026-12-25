//! What a picture says of itself in its first bytes. This is all the server
//! reads of one: a confined process decodes it (AD-19).

/// A format of pictures that is recognized.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ImageFormat {
    /// PNG, animated or not.
    Png,
    /// JPEG.
    Jpeg,
    /// GIF.
    Gif,
    /// WebP.
    Webp,
}

/// What the first bytes of a picture say. Nothing of it was checked against
/// the picture itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageHeader {
    /// Its format.
    pub format: ImageFormat,
    /// Its width and its height, in pixels, neither of which is zero. Those of a
    /// GIF hold its first frame, which readers show whole though it is larger
    /// than the screen the file gives. `None`
    /// when these bytes do not say it: they end too early, or are not what the
    /// readers of the format expect.
    pub sides: Option<(u32, u32)>,
}

/// What the picture whose file starts with `start` says of itself, or `None`
/// when it is no picture of a format that is recognized. Neither the name nor
/// the type a sender gives the file counts.
///
/// A JPEG may have hundreds of kilobytes before its sides, such as a color
/// profile or a small copy of itself, and a GIF a long comment: whoever gets none may ask again with more
/// bytes.
///
/// ```
/// use tabellarius_mime::{ImageFormat, image_header};
///
/// let header = image_header(b"GIF89a\x40\x01\xf0\x00\x00\x00\x00;").expect("a picture");
/// assert_eq!(header.format, ImageFormat::Gif);
/// assert_eq!(header.sides, Some((320, 240)));
/// assert_eq!(image_header(b"MZ\x90\x00"), None);
/// ```
pub fn image_header(start: &[u8]) -> Option<ImageHeader> {
    let (format, sides) = if start.starts_with(b"\x89PNG\r\n\x1a\n") {
        (ImageFormat::Png, png(start))
    } else if start.starts_with(b"\xff\xd8\xff") {
        (ImageFormat::Jpeg, jpeg(start))
    } else if start.starts_with(b"GIF87a") || start.starts_with(b"GIF89a") {
        (ImageFormat::Gif, gif(start))
    } else if start.starts_with(b"RIFF") && start.get(8..12) == Some(b"WEBP") {
        (ImageFormat::Webp, webp(start))
    } else {
        return None;
    };
    Some(ImageHeader {
        format,
        sides: sides.filter(|&(width, height)| width > 0 && height > 0),
    })
}

fn bytes_at<const COUNT: usize>(bytes: &[u8], position: usize) -> Option<[u8; COUNT]> {
    bytes.get(position..)?.first_chunk().copied()
}

fn png(start: &[u8]) -> Option<(u32, u32)> {
    if bytes_at(start, 12)? != *b"IHDR" {
        return None;
    }
    let side = |position| bytes_at(start, position).map(u32::from_be_bytes);
    Some((side(16)?, side(20)?))
}

/// Where a GIF has the sides of its screen.
const GIF_SCREEN: usize = 6;

/// The sides of the screen, or of what the first frame takes of it and beyond.
fn gif(start: &[u8]) -> Option<(u32, u32)> {
    let side = |position| bytes_at(start, position).map(u16::from_le_bytes);
    let (width, height) = (side(GIF_SCREEN)?.into(), side(GIF_SCREEN + 2)?.into());
    match gif_frame(start, gif_blocks(start)?) {
        GifFrame::At { sides, .. } => Some((sides.0.max(width), sides.1.max(height))),
        GifFrame::None => Some((width, height)),
        GifFrame::Cut => None,
    }
}

/// What comes next in a GIF.
enum GifFrame {
    /// A frame: how far it goes on the screen, and where its data starts.
    At { sides: (u32, u32), data: usize },
    /// No other frame, but the end or what no reader knows.
    None,
    /// The bytes end before that is known.
    Cut,
}

/// Where the table of colors a header may have ends, by the byte that tells of
/// it.
fn past_gif_colors(position: usize, flags: u8) -> usize {
    let has_colors = flags & 0x80 != 0;
    position
        + if has_colors {
            3 << ((flags & 7) + 1)
        } else {
            0
        }
}

/// Where the blocks of a GIF start.
fn gif_blocks(start: &[u8]) -> Option<usize> {
    Some(past_gif_colors(13, *start.get(10)?))
}

/// The place after the pieces of data that start at `position`, each of which
/// gives its length.
fn past_gif_data(bytes: &[u8], mut position: usize) -> Option<usize> {
    loop {
        let length = usize::from(*bytes.get(position)?);
        position += 1 + length;
        if length == 0 {
            return Some(position);
        }
    }
}

/// The next frame from `position` on, where a block starts.
fn gif_frame(bytes: &[u8], mut position: usize) -> GifFrame {
    loop {
        match bytes.get(position) {
            None => return GifFrame::Cut,
            Some(b'!') => match past_gif_data(bytes, position + 2) {
                Some(after) => position = after,
                None => return GifFrame::Cut,
            },
            Some(b',') => {
                let Some([left, top, width, height]) =
                    bytes_at::<8>(bytes, position + 1).map(|sides| {
                        let (sides, _) = sides.as_chunks::<2>();
                        [0, 1, 2, 3].map(|side| u32::from(u16::from_le_bytes(sides[side])))
                    })
                else {
                    return GifFrame::Cut;
                };
                let Some(&flags) = bytes.get(position + 9) else {
                    return GifFrame::Cut;
                };
                return GifFrame::At {
                    sides: (left + width, top + height),
                    // One byte says how the data is packed.
                    data: past_gif_colors(position + 10, flags) + 1,
                };
            }
            Some(_) => return GifFrame::None,
        }
    }
}

/// Has the screen of a GIF hold its first frame: a decoder that cuts it to the
/// screen would see less than readers show. Any other file stays as it is.
pub fn show_first_frame(file: &mut [u8]) {
    let header = image_header(file).filter(|header| header.format == ImageFormat::Gif);
    let Some((width, height)) = header.and_then(|header| header.sides) else {
        return;
    };
    let sides = [width, height].map(u16::try_from);
    if let ([Ok(width), Ok(height)], Some(screen)) =
        (sides, file.get_mut(GIF_SCREEN..GIF_SCREEN + 4))
    {
        screen[..2].copy_from_slice(&width.to_le_bytes());
        screen[2..].copy_from_slice(&height.to_le_bytes());
    }
}

/// Whether the picture in `file` has more than one frame: a GIF, an animated PNG
/// or an animated WebP.
///
/// ```
/// let still = b"GIF89a\x40\x01\xf0\x00\x00\x00\x00;";
/// assert!(!tabellarius_mime::is_animation(still));
/// ```
pub fn is_animation(file: &[u8]) -> bool {
    match image_header(file).map(|header| header.format) {
        Some(ImageFormat::Gif) => {
            let first = gif_blocks(file).map(|blocks| gif_frame(file, blocks));
            let Some(GifFrame::At { data, .. }) = first else {
                return false;
            };
            past_gif_data(file, data)
                .is_some_and(|after| matches!(gif_frame(file, after), GifFrame::At { .. }))
        }
        Some(ImageFormat::Png) => png_frames(file).is_some_and(|frames| frames > 1),
        Some(ImageFormat::Webp) => {
            const ANIMATED: u8 = 0b10;
            file.get(12..16) == Some(b"VP8X")
                && file.get(20).is_some_and(|flags| flags & ANIMATED != 0)
        }
        Some(ImageFormat::Jpeg) | None => false,
    }
}

/// The frames a PNG says it has, before its data.
fn png_frames(file: &[u8]) -> Option<u32> {
    let mut position = 8;
    loop {
        let length = u32::from_be_bytes(bytes_at(file, position)?);
        match &bytes_at(file, position + 4)? {
            b"acTL" => return bytes_at(file, position + 8).map(u32::from_be_bytes),
            b"IDAT" => return None,
            // The length, the name and the checksum are beside the data.
            _ => position = position.checked_add(12 + usize::try_from(length).ok()?)?,
        }
    }
}

/// Whether the file that starts with `start` is a picture of a format
/// [`image_header`] does not read, and some reader of mail or the system beside
/// it shows.
///
/// ```
/// use tabellarius_mime::is_other_picture;
///
/// assert!(is_other_picture(b"II*\x00\x08\x00\x00\x00"), "a TIFF");
/// assert!(!is_other_picture(b"GIF89a"));
/// assert!(!is_other_picture(b"BM, a text"));
/// ```
pub fn is_other_picture(start: &[u8]) -> bool {
    const STARTS: [&[u8]; 10] = [
        // TIFF, and its form for long files.
        b"II*\0",
        b"MM\0*",
        b"II+\0",
        b"MM\0+",
        // JPEG XL, bare and in a box.
        b"\xff\x0a",
        b"\0\0\0\x0cJXL ",
        // JPEG 2000.
        b"\0\0\0\x0cjP  ",
        // Photoshop.
        b"8BPS",
        // An icon.
        b"\0\0\x01\0",
        // A Windows metafile.
        b"\xd7\xcd\xc6\x9a",
    ];
    // AVIF and HEIC, by what the file says it is compatible with first.
    const BRANDS: [&[u8; 4]; 11] = [
        b"avif", b"avis", b"heic", b"heix", b"heim", b"heis", b"hevc", b"hevx", b"mif1", b"mif2",
        b"msf1",
    ];
    let is_bitmap = || {
        // Two fields are kept at zero, and the next header is a short one.
        start.starts_with(b"BM")
            && start.get(6..10) == Some(&[0; 4])
            && start.get(15..18) == Some(&[0; 3])
    };
    let is_boxed = || {
        let brand = bytes_at(start, 8);
        start.get(4..8) == Some(b"ftyp") && brand.is_some_and(|brand| BRANDS.contains(&&brand))
    };
    let is_metafile = || start.starts_with(&[1, 0, 0, 0]) && start.get(40..44) == Some(b" EMF");
    STARTS.iter().any(|known| start.starts_with(known))
        || is_bitmap()
        || is_boxed()
        || is_metafile()
        || is_svg(start)
}

/// Whether a file is an SVG by its first element.
fn is_svg(start: &[u8]) -> bool {
    let text = start.trim_ascii_start();
    let text = text.strip_prefix(b"\xef\xbb\xbf").unwrap_or(text);
    text.starts_with(b"<svg")
        || (text.starts_with(b"<?xml") && text.windows(4).any(|word| word == b"<svg"))
}

/// The sides of the first frame. The segments before it are passed over by the
/// length each gives.
fn jpeg(start: &[u8]) -> Option<(u32, u32)> {
    let mut position = 2;
    loop {
        if *start.get(position)? != 0xff {
            return None;
        }
        position += 1;
        match *start.get(position)? {
            // A marker may follow any number of them.
            0xff => {}
            // These have no length.
            0x01 | 0xd0..=0xd8 => position += 1,
            // A scan, the end, or an escaped byte of a scan: no frame came.
            0x00 | 0xd9 | 0xda => return None,
            // The tables of Huffman and of the arithmetic coder, and one that is
            // reserved, stand among the frames.
            0xc0..=0xcf if !matches!(start[position], 0xc4 | 0xc8 | 0xcc) => {
                let side = |at| bytes_at(start, position + at).map(u16::from_be_bytes);
                return Some((side(6)?.into(), side(4)?.into()));
            }
            _ => {
                let length = u16::from_be_bytes(bytes_at(start, position + 1)?);
                // It counts itself.
                if length < 2 {
                    return None;
                }
                position += 1 + usize::from(length);
            }
        }
    }
}

fn webp(start: &[u8]) -> Option<(u32, u32)> {
    const SIDE_BITS: u32 = 14;
    const SIDE: u32 = (1 << SIDE_BITS) - 1;
    match &bytes_at(start, 12)? {
        b"VP8 " => {
            if bytes_at(start, 23)? != [0x9d, 0x01, 0x2a] {
                return None;
            }
            // The two bits above are a scale nobody applies.
            let side = |position| {
                let side = bytes_at(start, position).map(u16::from_le_bytes);
                side.map(|side| u32::from(side) & SIDE)
            };
            Some((side(26)?, side(28)?))
        }
        b"VP8L" => {
            if *start.get(20)? != 0x2f {
                return None;
            }
            let bits = u32::from_le_bytes(bytes_at(start, 21)?);
            Some(((bits & SIDE) + 1, ((bits >> SIDE_BITS) & SIDE) + 1))
        }
        b"VP8X" => {
            let side = |position| {
                let [low, middle, high] = bytes_at(start, position)?;
                Some(u32::from_le_bytes([low, middle, high, 0]) + 1)
            };
            Some((side(24)?, side(27)?))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    /// The pictures the decoders are tested with, all of one size, by the
    /// format their names end with.
    fn pictures() -> Vec<(String, Vec<u8>)> {
        let directory =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../sandbox/tests/pictures/small");
        let files = std::fs::read_dir(directory).expect("the pictures");
        let pictures = files.map(|file| {
            let path = file.expect("a picture").path();
            let name = path.extension().expect("a format").to_string_lossy();
            (name.into_owned(), std::fs::read(&path).expect("read"))
        });
        pictures.collect()
    }

    #[test]
    fn a_picture_of_each_format_says_its_sides() {
        let mut formats = Vec::new();
        for (name, file) in pictures() {
            let header = image_header(&file).expect("a picture");
            assert_eq!(header.sides, Some((80, 60)), "{name}");
            let format = format!("{:?}", header.format).to_lowercase();
            assert_eq!(format.replace("jpeg", "jpg"), name);
            formats.push(name);
        }
        formats.sort();
        formats.dedup();
        assert_eq!(formats, ["gif", "jpg", "png", "webp"]);
    }

    /// A frame of a GIF, as it is described.
    fn frame(left: u16, top: u16, width: u16, height: u16) -> Vec<u8> {
        let sides = [left, top, width, height].map(u16::to_le_bytes).concat();
        // One color table of two, and a piece of data.
        [
            &b","[..],
            &sides,
            b"\x80\0\0\0\xff\xff\xff\x02\x02\x4c\x01\0",
        ]
        .concat()
    }

    /// One whose screen has these sides.
    fn gif_of(width: u16, height: u16, blocks: &[&[u8]]) -> Vec<u8> {
        let sides = [width, height].map(u16::to_le_bytes).concat();
        let colors = b"\x80\0\0\0\0\0\xff\xff\xff";
        [&b"GIF89a"[..], &sides, colors, &blocks.concat()].concat()
    }

    #[test]
    fn a_gif_is_as_large_as_its_first_frame() {
        let sides = |file: &[u8]| image_header(file).expect("a picture").sides;
        let comment = b"!\xfe\x02hi\x01!\0";
        for (file, expected) in [
            (gif_of(1, 1, &[&frame(0, 0, 640, 480)]), (640, 480)),
            (
                gif_of(1, 1, &[comment, &frame(10, 20, 640, 480)]),
                (650, 500),
            ),
            (gif_of(800, 1, &[&frame(0, 0, 640, 480)]), (800, 480)),
            (gif_of(0, 0, &[&frame(0, 0, 640, 480)]), (640, 480)),
            // The later ones do not count, nor does what nobody knows.
            (
                gif_of(1, 1, &[&frame(0, 0, 1, 1), &frame(0, 0, 9, 9)]),
                (1, 1),
            ),
            (gif_of(3, 4, &[b";"]), (3, 4)),
            (gif_of(3, 4, &[b"\0", &frame(0, 0, 9, 9)]), (3, 4)),
        ] {
            assert_eq!(sides(&file), Some(expected));
            let mut shown = file.clone();
            show_first_frame(&mut shown);
            let width = u16::from_le_bytes([shown[6], shown[7]]);
            let height = u16::from_le_bytes([shown[8], shown[9]]);
            assert_eq!((u32::from(width), u32::from(height)), expected);
            assert_eq!((&shown[..6], &shown[10..]), (&file[..6], &file[10..]));
        }
        assert_eq!(
            sides(&gif_of(1, 1, &[comment])),
            None,
            "more has to be read"
        );
        // One that goes further than a screen can stays as it is.
        let far = gif_of(1, 1, &[&frame(1, 0, u16::MAX, 1)]);
        let png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\x01\0\0\0\x02\0".to_vec();
        for file in [far, png, b"GIF89a\x01".to_vec()] {
            let mut same = file.clone();
            show_first_frame(&mut same);
            assert_eq!(same, file);
        }
    }

    #[test]
    fn an_animation_has_more_than_one_frame() {
        for file in std::fs::read_dir(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../sandbox/tests/pictures/small"),
        )
        .expect("the pictures")
        {
            let path = file.expect("a picture").path();
            let name = path.file_name().expect("a name").to_string_lossy();
            let file = std::fs::read(&path).expect("read");
            assert_eq!(is_animation(&file), name.starts_with("animated"), "{name}");
        }
        let (one, other) = (frame(0, 0, 9, 9), frame(0, 0, 9, 9));
        let pause = b"!\xf9\x04\0\0\0\0\0";
        assert!(is_animation(&gif_of(9, 9, &[pause, &one, pause, &other])));
        assert!(!is_animation(&gif_of(9, 9, &[pause, &one, pause, b";"])));
        assert!(!is_animation(&gif_of(9, 9, &[&one, b";", &other])));
        let png = |chunks: &[&[u8]]| [b"\x89PNG\r\n\x1a\n", &chunks.concat()[..]].concat();
        let header = b"\0\0\0\x01IHDR\0\0\0\0\0";
        let frames = |count| [b"\0\0\0\x08acTL\0\0\0", &[count][..], &[0; 8]].concat();
        let data = b"\0\0\0\0IDAT\0\0\0\0";
        assert!(is_animation(&png(&[header, &frames(2), data])));
        assert!(!is_animation(&png(&[header, &frames(1), data])));
        assert!(!is_animation(&png(&[header, data, &frames(2)])));
        assert!(!is_animation(b"\x89PNG\r\n\x1a\n\xff\xff\xff\xffxxxx"));
    }

    #[test]
    fn the_pictures_no_child_reads_are_known() {
        let bitmap = [&b"BM\x99\0\0\0\0\0\0\0\x36\0\0\0\x28\0\0\0"[..], &[1; 20]].concat();
        let metafile = [&b"\x01\0\0\0"[..], &[7; 36], b" EMF"].concat();
        for start in [
            &bitmap[..],
            &metafile,
            b"MM\0*",
            b"\0\0\0\x1cftypavif\0\0\0\0",
            b"\0\0\0\x18ftypheic\0\0\0\0",
            b"\xff\x0a\x01",
            b"<svg xmlns='x'>",
            b"\xef\xbb\xbf<?xml version='1.0'?><!-- x --><svg>",
        ] {
            assert!(is_other_picture(start), "{start:?}");
            assert_eq!(image_header(start), None);
        }
        for start in [
            &b"BM, says the letter, and more of it"[..],
            b"\0\0\0\x18ftypisom\0\0\0\0",
            b"<html><svg>",
            b"<?xml version='1.0'?><note/>",
            b"%PDF-1.7",
            b"",
        ] {
            assert!(!is_other_picture(start), "{start:?}");
        }
        for (name, file) in pictures() {
            assert!(!is_other_picture(&file), "{name}");
        }
    }

    /// What a file has where its sides would be is not always a header.
    #[test]
    fn sides_are_read_from_a_header_alone() {
        let sides = |file: &[u8]| image_header(file).expect("a picture").sides;
        let png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\x01\0\0\0\x02\0";
        assert_eq!(sides(png), Some((256, 512)));
        assert_eq!(
            sides(&png.map(|byte| if byte == b'H' { b'h' } else { byte })),
            None
        );

        // The two bits above the 14 of a side are a scale.
        let lossy = *b"RIFF\0\0\0\0WEBPVP8 \0\0\0\0\0\0\0\x9d\x01\x2a\x40\xc1\xf0\x40";
        assert_eq!(sides(&lossy), Some((0x140, 0xf0)));
        let lossless = *b"RIFF\0\0\0\0WEBPVP8L\0\0\0\0\x2f\x3f\xc1\x3b\x00";
        assert_eq!(sides(&lossless), Some((0x140, 0xf0)));
        for (file, places) in [(&lossy[..], 23..26), (&lossless, 20..21)] {
            for place in places {
                let mut other = file.to_vec();
                other[place] ^= 1;
                assert_eq!(sides(&other), None, "{place}");
            }
        }
    }

    /// Cut anywhere, it is the same picture or none, and says its sides from
    /// some byte on.
    #[test]
    fn a_file_that_is_cut_never_says_something_else() {
        for (name, file) in pictures() {
            let whole = image_header(&file).expect("a picture");
            let mut is_known = false;
            for end in 0..file.len() {
                let Some(header) = image_header(&file[..end]) else {
                    assert!(end < 12, "{name}: {end}");
                    continue;
                };
                assert_eq!(header.format, whole.format);
                assert!(header.sides.is_some() || !is_known, "{name}: {end}");
                is_known = header.sides.is_some();
                assert!(!is_known || header == whole, "{name}: {end}");
            }
            assert!(is_known, "{name}");
        }
    }

    #[test]
    fn what_stands_before_the_frame_of_a_jpeg_is_passed_over() {
        let sides = |segments: &[&[u8]]| {
            let file = [&b"\xff\xd8"[..], &segments.concat()].concat();
            image_header(&file).expect("a picture").sides
        };
        let frame: &[u8] = b"\xff\xc2\x00\x0b\x08\x01\x02\x03\x04\x01";
        let known = Some((0x304, 0x102));
        assert_eq!(sides(&[frame]), known);
        let long = [&b"\xff\xe1\xff\xff"[..], &[0xff; 0xfffd]].concat();
        for before in [
            &long[..],
            b"\xff\xff\xff\xff\xe0\x00\x02",
            b"\xff\x01\xff\xd0",
            b"\xff\xc4\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x00\x00",
            b"\xff\xc8\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x00\x00",
            b"\xff\xcc\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x00\x00",
        ] {
            assert_eq!(sides(&[before, before, frame]), known, "{before:?}");
        }
        for before in [
            &b"\xff\xe0\x00\x01"[..],
            b"\xff\xda\x00\x02",
            b"\xff\xd9",
            b"\xff\xe0\x00\x02\x00",
        ] {
            assert_eq!(sides(&[before, frame]), None, "{before:?}");
        }
    }

    /// A height of zero in a JPEG is told later, and the screen of a GIF may be
    /// that of its first frame.
    #[test]
    fn a_side_of_zero_is_not_known() {
        for file in [
            &b"GIF89a\x00\x00\x01\x00"[..],
            b"\xff\xd8\xff\xc0\x00\x0b\x08\x00\x00\x03\x04\x01",
        ] {
            assert_eq!(image_header(file).expect("a picture").sides, None);
        }
    }
}
