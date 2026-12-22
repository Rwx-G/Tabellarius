//! The network listeners of the bootstrap file. No protocol of this build
//! serves one yet, so each is refused, alone and in the log; the story that
//! brings a protocol opens its listeners here, before the server says it is
//! ready.

use crate::bootstrap::Listener;

/// The protocols of this build that serve a network listener.
const SERVED_PROTOCOLS: &[&str] = &[];

/// Logs every listener of `listeners` whose protocol this build does not
/// serve; returns how many.
pub(crate) fn refuse_unserved(listeners: &[Listener]) -> usize {
    let mut refused = 0;
    for listener in listeners {
        if !SERVED_PROTOCOLS.contains(&listener.protocol.as_str()) {
            tracing::error!(
                protocol = %listener.protocol,
                address = %listener.address,
                "listener refused: this build does not serve its protocol"
            );
            refused += 1;
        }
    }
    refused
}
