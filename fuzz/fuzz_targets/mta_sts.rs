//! What a stranger publishes for MTA-STS (`fetch`): the policy, and its
//! records, one a line. What reads of either is written in a form that reads
//! to the same.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_fetch::{Decision, Policy, PolicyId};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::MTA_STS_MAX_AGE_MAX;
use tabellarius_types::mta_sts::{MtaStsMode, VERSION};

fuzz_target!(|bytes: &[u8]| {
    if let Some(id) = PolicyId::of_records(bytes.split(|&byte| byte == b'\n')) {
        assert_eq!(PolicyId::parse(id.as_str()).as_ref(), Some(&id));
        let record = format!("v={VERSION}; id={};", id.as_str());
        assert_eq!(PolicyId::of_records([record.as_bytes()]), Some(id));
    }

    let policy = match Policy::parse(bytes) {
        Ok(policy) => policy,
        Err(reason) => return assert!(!reason.to_string().is_empty()),
    };
    assert_eq!(
        Policy::parse(policy.to_string().as_bytes()).as_ref(),
        Ok(&policy)
    );
    assert!(policy.max_age() <= MTA_STS_MAX_AGE_MAX);
    if policy.mode() == MtaStsMode::None {
        return;
    }
    assert!(!policy.mx().is_empty());
    for mx in policy.mx() {
        // A host the pattern stands for, unless it is too long for a name.
        let host = mx.to_string().replacen('*', "a", 1);
        if let Ok(host) = DomainName::parse(&host) {
            assert_eq!(policy.decision(&host), Decision::Matches);
        }
    }
});
