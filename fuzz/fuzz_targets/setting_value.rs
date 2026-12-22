//! Setting values (`config`, AD-23): the text a person types on the command
//! line, for any type. A value that parses must be written back in a form
//! that parses to it.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_config::Value;
use tabellarius_fuzz::SettingInput;
use tabellarius_types::text::is_one_line;

fuzz_target!(|input: SettingInput<'_>| {
    match Value::parse(input.kind(), input.text) {
        Ok(value) => {
            assert_eq!(value.kind(), input.kind());
            let written = value.to_string();
            assert_eq!(Value::parse(input.kind(), &written), Ok(value));
        }
        Err(refusal) => assert!(is_one_line(&refusal.to_string())),
    }
});
