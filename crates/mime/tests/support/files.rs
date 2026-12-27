//! Files as messages carry them, built field by field: those a tool would write,
//! and those that lie. Nothing in them runs. Shared by the tests of the crate,
//! the cost of the worst of them, and the seeds of the fuzz target.

#![allow(dead_code, reason = "each of those that include it uses a part of it")]

/// The file of a zip, as its directory and its own header have it.
#[derive(Clone)]
pub struct Zipped {
    pub name: Vec<u8>,
    /// The name in the header before the file.
    pub local_name: Vec<u8>,
    pub flags: u16,
    pub extra: Vec<u8>,
    pub content: Vec<u8>,
}

pub fn zipped(name: &str) -> Zipped {
    Zipped {
        name: name.into(),
        local_name: name.into(),
        flags: 0,
        extra: Vec::new(),
        content: b"content".to_vec(),
    }
}

const NO_SUM: [u8; 4] = [0; 4];

fn sized(length: usize) -> [u8; 4] {
    u32::try_from(length).expect("a short file").to_le_bytes()
}

fn short(length: usize) -> [u8; 2] {
    u16::try_from(length).expect("a short text").to_le_bytes()
}

/// The end of the directory of a zip.
pub fn zip_end(entries: usize, size: usize, offset: usize, comment: &[u8]) -> Vec<u8> {
    let count = u16::try_from(entries % 65_536).expect("less").to_le_bytes();
    [
        &b"PK\x05\x06\0\0\0\0"[..],
        &count,
        &count,
        &sized(size),
        &sized(offset),
        &short(comment.len()),
        comment,
    ]
    .concat()
}

/// The files and the directory of a zip, without its end, and where the
/// directory starts.
pub fn zip_body(files: &[Zipped]) -> (Vec<u8>, usize) {
    let mut bytes = Vec::new();
    let mut directory = Vec::new();
    for file in files {
        let about = [
            &file.flags.to_le_bytes()[..],
            b"\0\0\0\0\0\0",
            &NO_SUM,
            &sized(file.content.len()),
            &sized(file.content.len()),
        ]
        .concat();
        directory.extend_from_slice(b"PK\x01\x02\x14\0\x14\0");
        directory.extend_from_slice(&about);
        directory.extend_from_slice(&short(file.name.len()));
        directory.extend_from_slice(&short(file.extra.len()));
        directory.extend_from_slice(&[0; 10]);
        directory.extend_from_slice(&sized(bytes.len()));
        directory.extend_from_slice(&file.name);
        directory.extend_from_slice(&file.extra);
        bytes.extend_from_slice(b"PK\x03\x04\x14\0");
        bytes.extend_from_slice(&about);
        bytes.extend_from_slice(&short(file.local_name.len()));
        bytes.extend_from_slice(b"\0\0");
        bytes.extend_from_slice(&file.local_name);
        bytes.extend_from_slice(&file.content);
    }
    let start = bytes.len();
    bytes.extend_from_slice(&directory);
    (bytes, start)
}

pub fn zip(files: &[Zipped]) -> Vec<u8> {
    let (mut bytes, start) = zip_body(files);
    let end = zip_end(files.len(), bytes.len() - start, start, b"");
    bytes.extend_from_slice(&end);
    bytes
}

pub fn zip_of(names: &[&str]) -> Vec<u8> {
    zip(&names.iter().map(|name| zipped(name)).collect::<Vec<_>>())
}

/// A zip of one file whose own header has this `name`, and to which each of the
/// `count` entries of its directory points.
pub fn zip_of_one_header(name: Vec<u8>, count: usize) -> Vec<u8> {
    let file = Zipped {
        name: Vec::new(),
        local_name: name,
        ..zipped("")
    };
    let (mut bytes, start) = zip_body(&[file]);
    let entry = bytes.split_off(start);
    bytes.extend(entry.repeat(count));
    let end = zip_end(count, entry.len() * count, start, b"");
    bytes.extend(end);
    bytes
}

/// A document of today's Office with these files beside its own.
pub fn office(names: &[&str]) -> Vec<u8> {
    zip_of(
        &[
            &["[Content_Types].xml", "_rels/.rels", "word/document.xml"],
            names,
        ]
        .concat(),
    )
}

/// An entry of a tar of this `kind`, whose header says `size`.
pub fn tar_entry(name: &str, kind: u8, size: usize, data: &[u8]) -> Vec<u8> {
    let mut entry = vec![0; 512];
    entry[..name.len()].copy_from_slice(name.as_bytes());
    entry[100..108].copy_from_slice(b"0000644\0");
    entry[108..116].copy_from_slice(b"0000000\0");
    entry[116..124].copy_from_slice(b"0000000\0");
    entry[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    entry[136..148].copy_from_slice(b"00000000000\0");
    entry[148..156].copy_from_slice(b"        ");
    entry[156] = kind;
    entry[257..265].copy_from_slice(b"ustar\x0000");
    let sum: u32 = entry.iter().map(|&byte| u32::from(byte)).sum();
    entry[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    entry.extend_from_slice(data);
    entry.resize(entry.len().next_multiple_of(512), 0);
    entry
}

pub fn tar_file(name: &str, data: &[u8]) -> Vec<u8> {
    tar_entry(name, b'0', data.len(), data)
}

/// The attributes of the entry after it, as POSIX has them.
pub fn tar_attributes(records: &[&str]) -> Vec<u8> {
    let mut data = String::new();
    for record in records {
        // The length counts itself.
        let mut length = record.len() + 2;
        while length != record.len() + 2 + length.to_string().len() {
            length = record.len() + 2 + length.to_string().len();
        }
        data.push_str(&format!("{length} {record}\n"));
    }
    tar_entry("attributes", b'x', data.len(), data.as_bytes())
}

pub fn tar(entries: &[Vec<u8>]) -> Vec<u8> {
    [&entries.concat()[..], &[0; 1024]].concat()
}

fn crc32(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0_u32, |sum, &byte| {
        (0..8).fold(sum ^ u32::from(byte), |sum, _| {
            (sum >> 1) ^ if sum & 1 == 1 { 0xedb8_8320 } else { 0 }
        })
    })
}

/// One block of a RAR of version 4.
pub fn rar4_block(kind: u8, flags: u16, fields: &[u8], data: &[u8]) -> Vec<u8> {
    let header = [
        &[kind][..],
        &flags.to_le_bytes(),
        &short(7 + fields.len()),
        fields,
    ]
    .concat();
    let sum = crc32(&header).to_le_bytes();
    [&sum[..2], &header, data].concat()
}

/// A number as RAR 5 writes it: seven bits in each byte, the lowest first.
fn rar5_number(mut number: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    while number > 0x7f {
        bytes.push(number as u8 | 0x80);
        number >>= 7;
    }
    bytes.push(number as u8);
    bytes
}

pub const RAR5_START: &[u8] = b"Rar!\x1a\x07\x01\x00";

/// An empty file in a RAR of version 5.
pub fn rar5_file(name: &[u8]) -> Vec<u8> {
    rar5_header(&[&[2, 0, 0, 0, 0, 0, 0][..], &rar5_number(name.len()), name].concat())
}

/// The same with `records`, which say more of the file.
pub fn rar5_with_records(records: &[u8]) -> Vec<u8> {
    let length = rar5_number(records.len());
    let about = [0, 0, 0, 0, 0, 1, b'a'];
    rar5_header(&[&[2, 1][..], &length, &about, records].concat())
}

/// The same, whose records would start before its header.
pub fn rar5_with_lost_records(name: &[u8]) -> Vec<u8> {
    let extra = rar5_number(1 << 20);
    let about = [&[0, 0, 0, 0, 0][..], &rar5_number(name.len()), name].concat();
    rar5_header(&[&[2, 1][..], &extra, &about].concat())
}

fn rar5_header(fields: &[u8]) -> Vec<u8> {
    let header = [&rar5_number(fields.len())[..], fields].concat();
    [&crc32(&header).to_le_bytes()[..], &header].concat()
}

pub const RAR4_START: &[u8] = b"Rar!\x1a\x07\x00";

/// A file stored in a RAR of version 4.
pub fn rar4_file(name: &[u8], flags: u16, data: &[u8]) -> Vec<u8> {
    let fields = [
        &sized(data.len())[..],
        &sized(data.len()),
        &[2],
        &crc32(data).to_le_bytes(),
        &[0, 0, 0x21, 0x5c],
        &[20, 0x30],
        &short(name.len()),
        &[0x20, 0, 0, 0],
        name,
    ]
    .concat();
    rar4_block(0x74, 0x8000 | flags, &fields, data)
}

pub fn rar4(files: &[Vec<u8>]) -> Vec<u8> {
    let main = rar4_block(0x73, 0, &[0; 6], b"");
    let end = rar4_block(0x7b, 0x4000, b"", b"");
    [RAR4_START, &main, &files.concat(), &end].concat()
}

/// A compound file whose directory has these names, each with its kind: 1 for a
/// storage, 2 for a stream and 5 for the root. `class` is that of the root.
pub fn compound(names: &[(&str, u8)], class: [u8; 16]) -> Vec<u8> {
    let mut bytes = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1".to_vec();
    // The header, then a sector of the content before the directory.
    bytes.resize(1024, 0);
    for (name, kind) in names {
        let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut entry = units.clone();
        entry.resize(64, 0);
        entry.extend(short(units.len() + 2));
        entry.extend([*kind, 1]);
        entry.resize(80, 0xff);
        entry.extend(if *kind == 5 { class } else { [0; 16] });
        entry.resize(128, 0);
        bytes.extend(entry);
    }
    bytes.resize(bytes.len().next_multiple_of(512), 0);
    bytes
}

/// What an old document of Word has.
pub const OLD_DOCUMENT: &[(&str, u8)] = &[
    ("Root Entry", 5),
    ("1Table", 2),
    ("WordDocument", 2),
    ("\u{5}SummaryInformation", 2),
    ("\u{1}CompObj", 2),
];

/// One attribute of a `winmail.dat`.
pub fn tnef_attribute(id: u32, data: &[u8]) -> Vec<u8> {
    let sum = data
        .iter()
        .fold(0_u16, |sum, &byte| sum.wrapping_add(byte.into()));
    [
        &[2][..],
        &id.to_le_bytes(),
        &sized(data.len()),
        data,
        &sum.to_le_bytes(),
    ]
    .concat()
}

/// A `winmail.dat` with an object of Outlook: a message that is a `winmail.dat`
/// itself, or something else.
pub fn tnef_holding(object: &[u8]) -> Vec<u8> {
    let value = [&[7; 16], object].concat();
    let mut properties = [
        &1_u32.to_le_bytes()[..],
        &[0x0d, 0, 0x01, 0x37, 1, 0, 0, 0],
        &sized(value.len()),
        &value,
    ]
    .concat();
    properties.resize(properties.len().next_multiple_of(4), 0);
    [
        &b"\x78\x9f\x3e\x22\x01\0"[..],
        &tnef_attribute(0x0006_9002, &[0; 14]),
        &tnef_attribute(0x0001_8010, b"A message\0"),
        &tnef_attribute(0x0006_9005, &properties),
    ]
    .concat()
}

/// A `winmail.dat` with a file that has a `short` name, a `long` one and this
/// content.
pub fn tnef(short_name: &str, long: &str, content: &[u8]) -> Vec<u8> {
    let units: Vec<u8> = long.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut value = units.clone();
    value.resize(units.len().next_multiple_of(4), 0);
    let properties = [
        &3_u32.to_le_bytes()[..],
        // A number, a named flag, and the name.
        &[0x03, 0, 0x05, 0x37, 1, 0, 0, 0],
        &[0x0b, 0, 0x01, 0x80],
        &[7; 16],
        &[1, 0, 0, 0, 3, 0, 0, 0, b'a', 0, 0, 0],
        &[1, 0, 0, 0],
        &[0x1f, 0, 0x07, 0x37, 1, 0, 0, 0],
        &sized(units.len()),
        &value,
    ]
    .concat();
    [
        &b"\x78\x9f\x3e\x22\x01\0"[..],
        &tnef_attribute(0x0006_9002, &[0; 14]),
        &tnef_attribute(0x0001_8010, format!("{short_name}\0").as_bytes()),
        &tnef_attribute(0x0006_800f, content),
        &tnef_attribute(0x0006_9005, &properties),
    ]
    .concat()
}

/// The start of a program of Windows, and nothing that runs.
pub fn program() -> Vec<u8> {
    let mut bytes = b"MZ".to_vec();
    bytes.resize(0x3c, 0);
    bytes.extend(0x80_u32.to_le_bytes());
    bytes.resize(0x80, 0);
    bytes.extend_from_slice(b"PE\0\0");
    bytes.resize(512, 0);
    bytes
}
