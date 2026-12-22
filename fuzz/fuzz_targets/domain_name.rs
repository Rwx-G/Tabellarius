//! Domain names (`types`): the text an Administrator types, in the form the
//! DNS holds or in the Unicode one, on the command line, in the bootstrap
//! file or in a request. One that reads has one stored form, which every
//! reader gives back.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_types::host::{DomainName, HostSet};

fuzz_target!(|text: &str| {
    let name = match DomainName::parse_typed(text) {
        Ok(name) => name,
        Err(rule) => return assert!(!rule.to_string().is_empty()),
    };
    assert!(name.as_str().is_ascii());
    assert_eq!(DomainName::parse(name.as_str()).as_ref(), Ok(&name));
    assert_eq!(DomainName::parse_typed(name.as_str()).as_ref(), Ok(&name));
    if let Some(unicode) = name.to_unicode() {
        assert!(!unicode.contains(char::is_control), "{unicode:?}");
        assert_eq!(DomainName::parse_typed(&unicode).as_ref(), Ok(&name));
    }

    let mail_host = DomainName::parse("mail.example.com").expect("a name");
    let server = HostSet::new(mail_host).expect("short enough");
    let mut hosts = server.clone();
    if hosts.add_domain(&name, &[].into()).is_err() {
        assert_eq!(hosts, server);
    }
    for (derived, host) in hosts.iter() {
        assert!(
            host.domain
                .as_ref()
                .is_none_or(|domain| derived.is_below(domain))
        );
    }
});
