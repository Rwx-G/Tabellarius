//! Id parsers (`types`, `crypto`, `store`): the text forms of the ids a
//! database allocates, which share one parser, 256-bit ids, blob ids, queue
//! blob ids and intent ids, as paths, URLs and database rows carry them. An
//! id that parses has one text form: it renders back to the input. The secret
//! of an App password, which a person types, has several: they are one secret.

#![no_main]

use std::str::FromStr;

use libfuzzer_sys::fuzz_target;
use tabellarius_crypto::{AppPasswordSecret, BlobId};
use tabellarius_store::IntentId;
use tabellarius_types::id::{AccountId, QueueBlobId, parse_id256, write_id256};

fn renders_back<T: FromStr + ToString>(text: &str) {
    if let Ok(id) = T::from_str(text) {
        assert_eq!(
            id.to_string(),
            text,
            "an id renders to the text it parsed from"
        );
    }
}

fuzz_target!(|text: &str| {
    renders_back::<AccountId>(text);
    renders_back::<QueueBlobId>(text);
    renders_back::<BlobId>(text);
    if let Ok(bytes) = parse_id256(text) {
        let mut rendered = String::new();
        write_id256(&bytes, &mut rendered).expect("a String takes the text");
        assert_eq!(rendered, text);
    }
    if let Ok(id) = IntentId::new(text) {
        assert_eq!(id.as_str(), text);
    }
    if let Some(secret) = AppPasswordSecret::parse_typed(text) {
        let shown = secret.grouped();
        let again = AppPasswordSecret::parse_typed(&shown).expect("what is shown is accepted");
        assert_eq!(again.expose(), secret.expose());
    }
});
