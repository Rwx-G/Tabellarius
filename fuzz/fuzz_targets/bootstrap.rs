//! The bootstrap file (the binary): the TOML an administrator writes, read
//! before the server opens anything.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius::bootstrap::Bootstrap;

fuzz_target!(|content: &str| {
    match Bootstrap::parse(content) {
        Ok(bootstrap) => {
            assert!(bootstrap.data_directory.is_absolute());
            assert!(bootstrap.hosts.mail_host().as_str().contains('.'));
            assert!(bootstrap.listeners.iter().all(|l| !l.protocol.is_empty()));
        }
        Err(problem) => assert!(!problem.to_string().is_empty()),
    }
});
