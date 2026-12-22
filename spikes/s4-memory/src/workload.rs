//! The deterministic reference load. Everything is a pure function of the
//! corpus seed, the account number and the message number, so the two
//! engines see the same data, a crashed writer's messages can be rebuilt,
//! and a message's body text (the "blob" the engines never hold) is
//! regenerated from its blob reference wherever an index row is derived.
//!
//! - Vocabulary: [`VOCABULARY`] pseudo-words drawn with a Zipf law (s = 1),
//!   rank 0 most frequent, so query terms can be picked by frequency.
//! - Message size: log-normal, median [`SIZE_MEDIAN`] bytes, sigma
//!   [`SIZE_SIGMA`], which makes the mean about 100 KB (10 GB per 100,000
//!   messages, the NFR-2 import).
//! - Indexed text: subject, From, To and the plain-text body. The body
//!   length is log-normal, median [`TEXT_MEDIAN`] bytes, sigma
//!   [`TEXT_SIGMA`], capped at the message size and at 1 MB (FR-62). See
//!   VERDICT.md for why 2 KB.

use std::fmt::Write as _;

pub const SEED: u64 = 0x5131_5354_4f52_4147;
pub const VOCABULARY: usize = 50_000;
pub const SIZE_MEDIAN: f64 = 75_000.0;
pub const SIZE_SIGMA: f64 = 0.76;
pub const TEXT_MEDIAN: f64 = 2_000.0;
pub const TEXT_SIGMA: f64 = 1.0;
pub const TEXT_CAP: usize = 1_000_000;
const SIZE_CAP: f64 = 25_000_000.0;
pub const CORRESPONDENTS: usize = 1_500;
const DOMAINS: u64 = 200;

/// Set in a blob reference for the sentinel messages of the sentinel stage:
/// their body text carries [`INDEX_SENTINEL`].
pub const SENTINEL_FLAG: u64 = 1 << 63;
/// Present only in indexed body text, never in metadata.
pub const INDEX_SENTINEL: &str = "zqxindexonlysentinelzqx";
/// Present only in metadata (subject and sender), never in indexed text.
pub const META_SENTINEL: &str = "S1METASENTINEL-4b1d";

/// Mailboxes every account is created with, in id order from 1.
pub const MAILBOXES: [&str; 10] = [
    "INBOX", "Archive", "Sent", "Trash", "Junk", "Folder1", "Folder2", "Folder3", "Folder4",
    "Folder5",
];
pub const INBOX: u32 = 1;
const ARCHIVE: u32 = 2;
const SENT: u32 = 3;
pub const FIRST_FOLDER: u32 = 6;

pub const KW_SEEN: u32 = 1;
pub const KW_ANSWERED: u32 = 2;
pub const KW_FLAGGED: u32 = 4;

/// The latency account: the 50,000-message account of NFR-6, and the
/// "5 GB account" of NFR-11 (its blobs, which the engines do not hold,
/// add up to about 5 GB).
pub const LATENCY_ACCOUNT: u32 = 0;
/// The NFR-2 import account, outside the 50 reference accounts.
pub const IMPORT_ACCOUNT: u32 = 100;

/// Messages of reference account `account` (0..50): account 0 holds
/// 50,000, the others are spread evenly over 10,000 to 50,000.
pub fn account_messages(account: u32) -> u32 {
    if account == LATENCY_ACCOUNT {
        50_000
    } else {
        10_000 + (account - 1) * 40_000 / 48
    }
}

/// xorshift64*, as in S2: reproducible and dependency-free.
#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(mix(seed).max(1))
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    /// Uniform in [0, 1).
    pub fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Standard normal (Box-Muller).
    pub fn normal(&mut self) -> f64 {
        let u1 = self.unit().max(f64::MIN_POSITIVE);
        let u2 = self.unit();
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }

    pub fn log_normal(&mut self, median: f64, sigma: f64) -> f64 {
        median * (sigma * self.normal()).exp()
    }

    /// Log-uniform integer in [low, high].
    pub fn log_uniform(&mut self, low: u64, high: u64) -> u64 {
        let (a, b) = ((low as f64).ln(), (high as f64 + 1.0).ln());
        ((a + (b - a) * self.unit()).exp() as u64).clamp(low, high)
    }
}

/// splitmix64 finalizer, to seed from structured values.
pub fn mix(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

pub fn blob_ref(account: u32, number: u32) -> u64 {
    (u64::from(account) << 32) | u64::from(number)
}

fn blob_parts(blob: u64) -> (u32, u32, bool) {
    (
        ((blob & !SENTINEL_FLAG) >> 32) as u32,
        blob as u32,
        blob & SENTINEL_FLAG != 0,
    )
}

const SYLLABLES: [&str; 32] = [
    "ka", "lo", "mi", "ra", "te", "su", "no", "vi", "de", "pa", "ri", "zo", "be", "fu", "gi", "ha",
    "ne", "to", "ma", "li", "se", "do", "ku", "ve", "po", "ta", "bi", "mo", "ge", "ru", "sa", "ni",
];

pub struct Corpus {
    words: Vec<String>,
    /// Cumulative Zipf weights, normalized to 1.
    cdf: Vec<f64>,
    names: Vec<String>,
    /// Cumulative Zipf weights over an account's correspondents.
    correspondent_cdf: Vec<f64>,
}

fn zipf_cdf(count: usize) -> Vec<f64> {
    let mut total = 0.0;
    let mut cdf: Vec<f64> = (1..=count)
        .map(|rank| {
            total += 1.0 / rank as f64;
            total
        })
        .collect();
    for value in &mut cdf {
        *value /= total;
    }
    cdf
}

fn draw(cdf: &[f64], rng: &mut Rng) -> usize {
    let target = rng.unit();
    cdf.partition_point(|&value| value < target)
        .min(cdf.len() - 1)
}

impl Corpus {
    pub fn new() -> Self {
        let mut rng = Rng::new(SEED);
        let mut seen = std::collections::HashSet::new();
        let mut words = Vec::with_capacity(VOCABULARY);
        while words.len() < VOCABULARY {
            let syllables = 1 + rng.below(4) + u64::from(words.len() > 2_000);
            let word: String = (0..syllables)
                .map(|_| SYLLABLES[rng.below(SYLLABLES.len() as u64) as usize])
                .collect();
            if seen.insert(word.clone()) {
                words.push(word);
            }
        }
        let mut names = Vec::with_capacity(1_000);
        while names.len() < 1_000 {
            let name: String = (0..2 + rng.below(2))
                .map(|_| SYLLABLES[rng.below(SYLLABLES.len() as u64) as usize])
                .collect();
            if seen.insert(name.clone()) {
                names.push(name);
            }
        }
        Self {
            words,
            cdf: zipf_cdf(VOCABULARY),
            names,
            correspondent_cdf: zipf_cdf(CORRESPONDENTS),
        }
    }

    pub fn word(&self, rank: usize) -> &str {
        &self.words[rank]
    }

    fn random_word(&self, rng: &mut Rng) -> &str {
        &self.words[draw(&self.cdf, rng)]
    }

    /// The address of correspondent `index` of `account`.
    pub fn correspondent(&self, account: u32, index: usize) -> String {
        let hash = mix(u64::from(account) << 32 | index as u64);
        let first = &self.names[(hash % 1_000) as usize];
        let last = &self.names[((hash >> 16) % 1_000) as usize];
        format!("{first}.{last}@d{}.example", (hash >> 32) % DOMAINS)
    }

    /// The first name of correspondent `index` of `account`, a token of
    /// its address that header-field queries look for.
    pub fn correspondent_name(&self, account: u32, index: usize) -> &str {
        let hash = mix(u64::from(account) << 32 | index as u64);
        &self.names[(hash % 1_000) as usize]
    }

    pub fn owner(account: u32) -> String {
        format!("user{account}@mail.example")
    }

    fn text(&self, rng: &mut Rng, bytes: usize, out: &mut String) {
        let start = out.len();
        let mut sentence = 0;
        while out.len() - start < bytes {
            if out.len() > start {
                out.push(' ');
            }
            out.push_str(self.random_word(rng));
            sentence += 1;
            if sentence > 6 && rng.below(10) == 0 {
                out.push('.');
                sentence = 0;
            }
        }
    }

    /// The metadata of message `number` of `account` and the mailbox it is
    /// delivered to.
    pub fn message(&self, account: u32, number: u32) -> (crate::model::Message, u32) {
        let blob = blob_ref(account, number);
        let mut rng = Rng::new(blob);
        let size = rng
            .log_normal(SIZE_MEDIAN, SIZE_SIGMA)
            .clamp(1_000.0, SIZE_CAP) as u32;
        let sent = rng.below(10) == 0;
        let correspondent = self.correspondent(account, draw(&self.correspondent_cdf, &mut rng));
        let (from, to) = if sent {
            (Self::owner(account), correspondent)
        } else {
            (correspondent, Self::owner(account))
        };
        let mut subject = String::new();
        let subject_words = 3 + rng.below(8) as usize;
        for index in 0..subject_words {
            if index > 0 {
                subject.push(' ');
            }
            subject.push_str(self.random_word(&mut rng));
        }
        let mut keywords = 0;
        if rng.below(10) < 8 {
            keywords |= KW_SEEN;
        }
        if rng.below(10) == 0 {
            keywords |= KW_ANSWERED;
        }
        if rng.below(33) == 0 {
            keywords |= KW_FLAGGED;
        }
        let mailbox = if sent {
            SENT
        } else {
            match rng.below(20) {
                0..=12 => INBOX,
                13..=17 => ARCHIVE,
                other => FIRST_FOLDER + (other as u32 - 18) * 2 + rng.below(2) as u32,
            }
        };
        let received = 1_780_000_000_000 + i64::from(number) * 600_000 + rng.below(600_000) as i64;
        let msgid = format!("<{:016x}.{number}@mail.example>", mix(blob));
        (
            crate::model::Message {
                id: 0,
                blob,
                size,
                received,
                from,
                to,
                subject,
                msgid,
                keywords,
            },
            mailbox,
        )
    }

    /// Bytes of body text of `blob`: the indexed part of the message.
    pub fn text_len(&self, blob: u64) -> usize {
        let mut rng = Rng::new(mix(blob) ^ 0x7465_7874);
        let size = Rng::new(blob)
            .log_normal(SIZE_MEDIAN, SIZE_SIGMA)
            .clamp(1_000.0, SIZE_CAP);
        rng.log_normal(TEXT_MEDIAN, TEXT_SIGMA)
            .clamp(40.0, size.min(TEXT_CAP as f64)) as usize
    }

    /// The plain-text body of `blob`, the derived index rows' input.
    pub fn body_text(&self, blob: u64) -> String {
        let length = self.text_len(blob);
        let (_, _, sentinel) = blob_parts(blob);
        let mut rng = Rng::new(mix(blob) ^ 0x626f_6479);
        let mut text = String::with_capacity(length + 16);
        self.text(&mut rng, length, &mut text);
        if sentinel {
            let _ = write!(text, " {INDEX_SENTINEL} ");
            self.text(&mut rng, 200, &mut text);
        }
        text
    }

    /// The complete message of `blob` as it would sit in a blob file:
    /// headers, the text body, then an attachment of filler up to the
    /// message size. Written in pieces to `sink` so memory stays flat.
    pub fn raw_message(
        &self,
        message: &crate::model::Message,
        sink: &mut impl FnMut(&[u8]) -> std::io::Result<()>,
    ) -> std::io::Result<u64> {
        let mut head = String::new();
        let _ = write!(
            head,
            "From: {}\r\nTo: {}\r\nSubject: {}\r\nMessage-ID: {}\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\r\n",
            message.from, message.to, message.subject, message.msgid
        );
        let mut written = head.len() as u64;
        sink(head.as_bytes())?;
        let text = self.body_text(message.blob);
        written += text.len() as u64;
        sink(text.as_bytes())?;
        let tail = "\r\n--b\r\nContent-Type: application/octet-stream\r\n\
                    Content-Transfer-Encoding: base64\r\n\r\n";
        written += tail.len() as u64;
        sink(tail.as_bytes())?;
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut rng = Rng::new(mix(message.blob) ^ 0x6669_6c6c);
        let mut line = [0u8; 78];
        line[76] = b'\r';
        line[77] = b'\n';
        let mut buffer = Vec::with_capacity(64 * 1024);
        while written < u64::from(message.size) {
            for chunk in line[..76].chunks_mut(8) {
                let bits = rng.next();
                for (index, byte) in chunk.iter_mut().enumerate() {
                    *byte = ALPHABET[((bits >> (index * 6)) & 63) as usize];
                }
            }
            let take = (u64::from(message.size) - written).min(78) as usize;
            buffer.extend_from_slice(&line[..take]);
            written += take as u64;
            if buffer.len() >= 60 * 1024 {
                sink(&buffer)?;
                buffer.clear();
            }
        }
        if !buffer.is_empty() {
            sink(&buffer)?;
        }
        Ok(written)
    }

    /// Two consecutive words of `blob`'s body text at a position chosen
    /// by `rng`: a phrase that exists.
    pub fn phrase(&self, blob: u64, rng: &mut Rng) -> (String, String) {
        let text = self.body_text(blob);
        let words: Vec<&str> = text
            .split(|c: char| !c.is_alphanumeric())
            .filter(|word| !word.is_empty())
            .collect();
        let at = rng.below(words.len().saturating_sub(1).max(1) as u64) as usize;
        let second = words.get(at + 1).unwrap_or(&words[at]);
        (words[at].to_owned(), (*second).to_owned())
    }

    /// A correspondent index of `account` drawn with the Zipf law.
    pub fn random_correspondent(&self, rng: &mut Rng) -> usize {
        draw(&self.correspondent_cdf, rng)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_and_text_are_deterministic() {
        let corpus = Corpus::new();
        let other = Corpus::new();
        let (a, mailbox_a) = corpus.message(3, 77);
        let (b, mailbox_b) = other.message(3, 77);
        assert_eq!(a, b);
        assert_eq!(mailbox_a, mailbox_b);
        assert_eq!(corpus.body_text(a.blob), other.body_text(b.blob));
        assert!(corpus.body_text(a.blob).len() >= corpus.text_len(a.blob));
    }

    #[test]
    fn sizes_have_the_reference_median_and_mean() {
        let corpus = Corpus::new();
        let mut sizes: Vec<u32> = (0..20_000).map(|n| corpus.message(1, n).0.size).collect();
        sizes.sort_unstable();
        let median = f64::from(sizes[sizes.len() / 2]);
        let mean = sizes.iter().map(|&s| f64::from(s)).sum::<f64>() / sizes.len() as f64;
        assert!((70_000.0..80_000.0).contains(&median), "median {median}");
        assert!((92_000.0..108_000.0).contains(&mean), "mean {mean}");
    }

    #[test]
    fn the_raw_message_has_the_recorded_size() {
        let corpus = Corpus::new();
        let (message, _) = corpus.message(2, 5);
        let mut total = 0u64;
        let written = corpus
            .raw_message(&message, &mut |bytes| {
                total += bytes.len() as u64;
                Ok(())
            })
            .unwrap();
        assert_eq!(written, total);
        assert!(total >= u64::from(message.size));
    }

    #[test]
    fn sentinel_text_only_in_flagged_blobs() {
        let corpus = Corpus::new();
        let blob = blob_ref(1, 9);
        assert!(!corpus.body_text(blob).contains(INDEX_SENTINEL));
        assert!(
            corpus
                .body_text(blob | SENTINEL_FLAG)
                .contains(INDEX_SENTINEL)
        );
    }
}
