//! What FTS5 takes for a word, for what has to be known of a text before it is
//! searched: whether it has a word, how many, and how long the last one is.
//!
//! The tokenizer `unicode61` goes by the general category of a character,
//! which the standard library does not give: it calls alphabetic also the vowel
//! signs of the scripts of India and the letters in circles, at which FTS5 ends
//! a word. The test compares each character with what FTS5 does with it.

/// What a character is to FTS5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// In a word.
    Letter,
    /// An accent after its letter: it does not count, and ends no word.
    Mark,
    /// Between words.
    Between,
    /// No letter to the standard library, and maybe one to FTS5, which takes
    /// what its version of Unicode does not have for a letter: many pictures
    /// for instance.
    Unsure,
}

impl Class {
    pub(crate) fn of(character: char) -> Self {
        let is_mark = matches!(
            character,
            '\u{300}'..='\u{304}'
                | '\u{306}'..='\u{30c}'
                | '\u{30f}'
                | '\u{311}'
                | '\u{31b}'
                | '\u{323}'..='\u{328}'
                | '\u{32d}'
                | '\u{32e}'
                | '\u{330}'
                | '\u{331}'
        );
        if is_mark {
            Self::Mark
        } else if character.is_alphanumeric() {
            let after = BETWEEN.partition_point(|&(first, _)| first <= character);
            match after.checked_sub(1).map(|place| BETWEEN[place]) {
                Some((_, last)) if character <= last => Self::Between,
                _ => Self::Letter,
            }
        } else if character.is_ascii()
            || character.is_whitespace()
            || matches!(character, '\u{80}'..='\u{bf}' | '\u{2010}'..='\u{205e}')
        {
            // The signs and the quotes that people type around words.
            Self::Between
        } else {
            Self::Unsure
        }
    }
}

/// The characters the standard library calls alphanumeric and at which FTS5
/// ends a word, from the first one of a run to its last one. What is in a run
/// and not alphanumeric is no matter.
const BETWEEN: [(char, char); 123] = [
    ('\u{345}', '\u{36f}'),
    ('\u{5b0}', '\u{5c7}'),
    ('\u{610}', '\u{61a}'),
    ('\u{64b}', '\u{65f}'),
    ('\u{670}', '\u{670}'),
    ('\u{6d6}', '\u{6e4}'),
    ('\u{6e7}', '\u{6ed}'),
    ('\u{711}', '\u{711}'),
    ('\u{730}', '\u{73f}'),
    ('\u{7a6}', '\u{7b0}'),
    ('\u{816}', '\u{817}'),
    ('\u{81b}', '\u{823}'),
    ('\u{825}', '\u{827}'),
    ('\u{829}', '\u{82c}'),
    ('\u{8e4}', '\u{8fe}'),
    ('\u{900}', '\u{903}'),
    ('\u{93a}', '\u{93b}'),
    ('\u{93e}', '\u{94f}'),
    ('\u{955}', '\u{957}'),
    ('\u{962}', '\u{963}'),
    ('\u{981}', '\u{983}'),
    ('\u{9be}', '\u{9cc}'),
    ('\u{9d7}', '\u{9d7}'),
    ('\u{9e2}', '\u{9e3}'),
    ('\u{a01}', '\u{a03}'),
    ('\u{a3e}', '\u{a51}'),
    ('\u{a70}', '\u{a71}'),
    ('\u{a75}', '\u{a83}'),
    ('\u{abe}', '\u{acc}'),
    ('\u{ae2}', '\u{ae3}'),
    ('\u{b01}', '\u{b03}'),
    ('\u{b3e}', '\u{b57}'),
    ('\u{b62}', '\u{b63}'),
    ('\u{b82}', '\u{b82}'),
    ('\u{bbe}', '\u{bcc}'),
    ('\u{bd7}', '\u{bd7}'),
    ('\u{c01}', '\u{c03}'),
    ('\u{c3e}', '\u{c56}'),
    ('\u{c62}', '\u{c63}'),
    ('\u{c82}', '\u{c83}'),
    ('\u{cbe}', '\u{cd6}'),
    ('\u{ce2}', '\u{ce3}'),
    ('\u{d02}', '\u{d03}'),
    ('\u{d3e}', '\u{d4c}'),
    ('\u{d57}', '\u{d57}'),
    ('\u{d62}', '\u{d63}'),
    ('\u{d82}', '\u{d83}'),
    ('\u{dcf}', '\u{ddf}'),
    ('\u{df2}', '\u{df3}'),
    ('\u{e31}', '\u{e31}'),
    ('\u{e34}', '\u{e3a}'),
    ('\u{e4d}', '\u{e4d}'),
    ('\u{eb1}', '\u{eb1}'),
    ('\u{eb4}', '\u{ebc}'),
    ('\u{ecd}', '\u{ecd}'),
    ('\u{f71}', '\u{f83}'),
    ('\u{f8d}', '\u{fbc}'),
    ('\u{102b}', '\u{103e}'),
    ('\u{1056}', '\u{1059}'),
    ('\u{105e}', '\u{1060}'),
    ('\u{1062}', '\u{1064}'),
    ('\u{1067}', '\u{106d}'),
    ('\u{1071}', '\u{1074}'),
    ('\u{1082}', '\u{108d}'),
    ('\u{108f}', '\u{108f}'),
    ('\u{109a}', '\u{109d}'),
    ('\u{1712}', '\u{1713}'),
    ('\u{1732}', '\u{1733}'),
    ('\u{1752}', '\u{1753}'),
    ('\u{1772}', '\u{1773}'),
    ('\u{17b6}', '\u{17c8}'),
    ('\u{18a9}', '\u{18a9}'),
    ('\u{1920}', '\u{1938}'),
    ('\u{19b0}', '\u{19c0}'),
    ('\u{19c8}', '\u{19c9}'),
    ('\u{1a17}', '\u{1a1b}'),
    ('\u{1a55}', '\u{1a74}'),
    ('\u{1b00}', '\u{1b04}'),
    ('\u{1b35}', '\u{1b43}'),
    ('\u{1b80}', '\u{1b82}'),
    ('\u{1ba1}', '\u{1bad}'),
    ('\u{1be7}', '\u{1bf1}'),
    ('\u{1c24}', '\u{1c36}'),
    ('\u{1cf2}', '\u{1cf3}'),
    ('\u{1dd3}', '\u{1de6}'),
    ('\u{24b6}', '\u{24e9}'),
    ('\u{2de0}', '\u{2dff}'),
    ('\u{a674}', '\u{a67b}'),
    ('\u{a69f}', '\u{a69f}'),
    ('\u{a802}', '\u{a802}'),
    ('\u{a80b}', '\u{a80b}'),
    ('\u{a823}', '\u{a827}'),
    ('\u{a880}', '\u{a881}'),
    ('\u{a8b4}', '\u{a8c3}'),
    ('\u{a926}', '\u{a92a}'),
    ('\u{a947}', '\u{a952}'),
    ('\u{a980}', '\u{a983}'),
    ('\u{a9b4}', '\u{a9bf}'),
    ('\u{aa29}', '\u{aa36}'),
    ('\u{aa43}', '\u{aa43}'),
    ('\u{aa4c}', '\u{aa4d}'),
    ('\u{aa7b}', '\u{aa7b}'),
    ('\u{aab0}', '\u{aab0}'),
    ('\u{aab2}', '\u{aab4}'),
    ('\u{aab7}', '\u{aab8}'),
    ('\u{aabe}', '\u{aabe}'),
    ('\u{aaeb}', '\u{aaef}'),
    ('\u{aaf5}', '\u{aaf5}'),
    ('\u{abe3}', '\u{abea}'),
    ('\u{fb1e}', '\u{fb1e}'),
    ('\u{10a01}', '\u{10a0f}'),
    ('\u{11000}', '\u{11002}'),
    ('\u{11038}', '\u{11045}'),
    ('\u{11080}', '\u{11082}'),
    ('\u{110b0}', '\u{110b8}'),
    ('\u{11100}', '\u{11102}'),
    ('\u{11127}', '\u{11132}'),
    ('\u{11180}', '\u{11182}'),
    ('\u{111b3}', '\u{111bf}'),
    ('\u{116ab}', '\u{116b5}'),
    ('\u{16f51}', '\u{16f7e}'),
    ('\u{16f8f}', '\u{16f92}'),
    ('\u{1f130}', '\u{1f189}'),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::Site;

    #[tokio::test(flavor = "multi_thread")]
    async fn each_character_is_to_the_crate_what_it_is_to_fts5() {
        let site = Site::open("classes").await;
        let read = site.store().read(site.database(), |connection| {
            connection.pragma_update(None, "query_only", false)?;
            connection.execute_batch(
                "CREATE VIRTUAL TABLE temp.written USING fts5(
                     text, content = '', tokenize = 'unicode61 remove_diacritics 2');
                 CREATE VIRTUAL TABLE temp.words USING fts5vocab('temp', 'written', 'instance');",
            )?;
            let mut write =
                connection.prepare("INSERT INTO temp.written (rowid, text) VALUES (?1, ?2)")?;
            // Two letters around each: one word, or two when it is between.
            let characters = ('\u{1}'..='\u{33fff}').chain('\u{e0000}'..='\u{e01ff}');
            for character in characters.clone() {
                write.execute((i64::from(u32::from(character)), format!("q{character}q")))?;
            }
            let mut words = connection.prepare(
                "SELECT doc, count(*), max(length(term)) FROM temp.words GROUP BY doc ORDER BY doc",
            )?;
            let found = words.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
            for (character, found) in characters.zip(found) {
                let (row, words, longest): (u32, u32, u32) = found?;
                assert_eq!(row, u32::from(character));
                let expected = match (words, longest) {
                    (2, _) => Class::Between,
                    (1, 2) => Class::Mark,
                    _ => Class::Letter,
                };
                match Class::of(character) {
                    Class::Unsure => assert_ne!(expected, Class::Mark, "{character:?}"),
                    class => assert_eq!(class, expected, "{character:?}"),
                }
            }
            Ok(())
        });
        read.await.expect("compared");
    }
}
