//! A deterministic mail-like data set: messages with a sender, a subject, a
//! body and a receive time, a B-tree index on the time and an external
//! content FTS5 index on subject and body.

use rusqlite::{Connection, params};

pub const SCHEMA: &str = "
    CREATE TABLE messages(
        id INTEGER PRIMARY KEY,
        sender TEXT NOT NULL,
        subject TEXT NOT NULL,
        body TEXT NOT NULL,
        received INTEGER NOT NULL
    );
    CREATE INDEX messages_received ON messages(received);
    CREATE VIRTUAL TABLE messages_fts USING fts5(subject, body, content='messages', content_rowid='id');
";

/// Words the FTS queries search for; frequent in every body.
pub const COMMON_WORDS: [&str; 4] = ["meeting", "invoice", "report", "schedule"];

/// xorshift64*: reproducible and dependency-free.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.max(1))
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
}

/// Syllables without `q`, so no generated word shares a prefix with the
/// suite's index-only sentinel, which starts with `qq`.
const SYLLABLES: [&str; 16] = [
    "ka", "lo", "mi", "ra", "te", "su", "no", "vi", "de", "pa", "ri", "zo", "be", "fu", "gi", "ha",
];

pub struct Vocabulary {
    words: Vec<String>,
}

impl Vocabulary {
    pub fn new() -> Self {
        let mut rng = Rng::new(1);
        let mut words: Vec<String> = COMMON_WORDS.iter().map(|word| (*word).to_owned()).collect();
        while words.len() < 2000 {
            let syllables = 2 + rng.below(3);
            let word: String = (0..syllables)
                .map(|_| SYLLABLES[rng.below(SYLLABLES.len() as u64) as usize])
                .collect();
            words.push(word);
        }
        Self { words }
    }

    /// A word, skewed toward the start of the list like natural text.
    pub fn word(&self, rng: &mut Rng) -> &str {
        let len = self.words.len() as u64;
        let index = rng.below(len) * rng.below(len) / len;
        &self.words[index as usize]
    }

    pub fn text(&self, rng: &mut Rng, words: usize) -> String {
        let mut text = String::with_capacity(words * 7);
        for index in 0..words {
            if index > 0 {
                text.push(' ');
            }
            text.push_str(self.word(rng));
        }
        text
    }
}

pub struct Message {
    pub id: i64,
    pub sender: String,
    pub subject: String,
    pub body: String,
    pub received: i64,
}

pub fn message(vocabulary: &Vocabulary, rng: &mut Rng, id: i64, body_words: usize) -> Message {
    Message {
        id,
        sender: format!("{}@example.com", vocabulary.word(rng)),
        subject: vocabulary.text(rng, 6),
        body: vocabulary.text(rng, body_words),
        received: 1_780_000_000_000 + (rng.below(86_400_000 * 365) as i64),
    }
}

pub fn insert(connection: &Connection, message: &Message) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO messages(id, sender, subject, body, received) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            message.id,
            message.sender,
            message.subject,
            message.body,
            message.received
        ],
    )?;
    connection.execute(
        "INSERT INTO messages_fts(rowid, subject, body) VALUES (?1, ?2, ?3)",
        params![message.id, message.subject, message.body],
    )?;
    Ok(())
}

/// Inserts messages `first..first + count` in transactions of `batch`.
pub fn populate(
    connection: &Connection,
    first: i64,
    count: i64,
    body_words: usize,
    batch: i64,
    seed: u64,
) -> rusqlite::Result<()> {
    let vocabulary = Vocabulary::new();
    let mut rng = Rng::new(seed);
    let mut id = first;
    while id < first + count {
        let transaction = connection.unchecked_transaction()?;
        let end = (id + batch).min(first + count);
        while id < end {
            let words = if id % 10 == 0 {
                body_words * 5
            } else {
                body_words
            };
            insert(&transaction, &message(&vocabulary, &mut rng, id, words))?;
            id += 1;
        }
        transaction.commit()?;
    }
    Ok(())
}
