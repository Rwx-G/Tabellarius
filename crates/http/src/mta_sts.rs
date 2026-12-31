//! The policy document of MTA-STS (RFC 8461).

use std::sync::Arc;
use std::time::Duration;

use tabellarius_types::host::DomainName;
use tabellarius_types::mta_sts::{MtaStsMode, VERSION};

/// What the policy of a Hosted domain says beside the mail host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MtaStsPolicy {
    /// What a sending server does with mail it cannot deliver as the policy
    /// asks.
    pub mode: MtaStsMode,
    /// How long it keeps the policy.
    pub max_age: Duration,
}

/// The policy of a Hosted domain now; nothing for a domain that is none.
pub type MtaStsPolicies = Arc<dyn Fn(&DomainName) -> Option<MtaStsPolicy> + Send + Sync>;

impl MtaStsPolicy {
    /// The document, for a domain whose mail goes to `mail_host`.
    pub(crate) fn document(&self, mail_host: &DomainName) -> String {
        let max_age = self.max_age.as_secs();
        [
            &format!("version: {VERSION}"),
            &format!("mode: {}", self.mode),
            &format!("mx: {mail_host}"),
            &format!("max_age: {max_age}"),
        ]
        .map(|line| format!("{line}\r\n"))
        .concat()
    }
}
