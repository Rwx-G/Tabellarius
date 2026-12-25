//! What must hold of where any address leads.

use tabellarius_spam::content::Address;
use tabellarius_types::limits::SPAM_LINK_ADDRESS_MAX_BYTES;

/// Follows the redirectors in the address `text` is, if it is one.
///
/// # Panics
///
/// When something does not hold.
pub fn check(text: &str) {
    let Some(address) = Address::read(text) else {
        return;
    };
    let leads = address.unwrapped();
    let others = leads.named.iter().chain(&leads.rivals);
    let hosts = others.chain([&leads.end.host]);
    for host in hosts {
        assert!(!host.is_empty() && host.is_ascii());
        assert!(!host.contains(['/', '@', '?', '#', ' ', '\\']), "{host}");
    }
    assert!(leads.end.url.starts_with("http"));
    assert!(leads.end.url.len() <= SPAM_LINK_ADDRESS_MAX_BYTES);
    if !leads.is_unfinished {
        // Nothing is left to follow.
        let again = leads.end.unwrapped();
        assert!(again.end == leads.end && again.rivals.is_empty());
        assert!(again.named.iter().all(|host| leads.named.contains(host)));
    }
}
