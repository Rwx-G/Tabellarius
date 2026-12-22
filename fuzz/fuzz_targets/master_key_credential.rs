//! The Master key credential (`crypto`): the file systemd passes to the
//! service, loaded from the credential directory.

#![no_main]

use std::path::PathBuf;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tabellarius_crypto::{CREDENTIAL_NAME, CredentialName, MasterKeys};
use tabellarius_fuzz::{scratch_dir, write_file};

fn credential_dir() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| scratch_dir("master-key-credential"))
}

fuzz_target!(|content: &[u8]| {
    let dir = credential_dir();
    write_file(&dir.join(CREDENTIAL_NAME), content);
    if let Ok(master_keys) = MasterKeys::load(Some(dir), &CredentialName::default()) {
        let generations: Vec<_> = master_keys.generations().collect();
        assert!(
            !generations.is_empty(),
            "a loaded credential has a generation"
        );
        assert_eq!(
            generations.iter().max(),
            Some(&master_keys.current_generation())
        );
    }
});
