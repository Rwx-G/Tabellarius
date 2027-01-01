//! Which failed handshakes are worth an error in the log.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tabellarius_types::limits::TLS_FAULT_LOG_INTERVAL;

use crate::server::{HandshakeError, ServerTls, Serves};

/// What the server has to mend, whoever the peer is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Fault {
    Policy,
    NoCertificate,
}

impl Fault {
    fn of(error: &HandshakeError) -> Option<Self> {
        match error {
            HandshakeError::Policy(_) => Some(Self::Policy),
            HandshakeError::NoCertificate => Some(Self::NoCertificate),
            // Named one by one: another reason has to be thought about here.
            HandshakeError::NoName
            | HandshakeError::UnknownName
            | HandshakeError::NoChallenge
            | HandshakeError::TimedOut
            | HandshakeError::Failed(_) => None,
        }
    }
}

/// When each fault was last logged, for each protocol, by its name.
#[derive(Default)]
pub(crate) struct LoggedFaults(Mutex<HashMap<(&'static str, Fault), Duration>>);

impl ServerTls {
    /// Whether to log `error`, of a handshake made for `serves`, as an error:
    /// it is a fault of the server, and one of the same kind was not logged
    /// for this protocol within [`TLS_FAULT_LOG_INTERVAL`]. Any peer can run
    /// into it, as often as it connects.
    ///
    /// The caller logs it when this says so, since it is not said twice, and
    /// counts every failure.
    pub fn is_fault_to_log(&self, serves: Serves<'_>, error: &HandshakeError) -> bool {
        let Some(fault) = Fault::of(error) else {
            return false;
        };
        let protocol = match serves {
            Serves::Https => "https",
            Serves::Smtp { .. } => "smtp",
            Serves::Imap { .. } => "imap",
            Serves::Submission { .. } => "submission",
        };
        let now = self.clock.monotonic();
        let LoggedFaults(logged) = &self.logged_faults;
        let mut logged = logged.lock().unwrap_or_else(PoisonError::into_inner);
        let last = logged.get(&(protocol, fault));
        let is_due = last.is_none_or(|&at| now.saturating_sub(at) >= TLS_FAULT_LOG_INTERVAL);
        if is_due {
            logged.insert((protocol, fault), now);
        }
        is_due
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::Arc;

    use tabellarius_types::ManualClock;

    use super::*;
    use crate::tests::name;
    use crate::{Certificates, InvalidPolicy, PolicyText};

    #[test]
    fn each_fault_is_logged_once_in_a_while_for_each_protocol() {
        let clock = Arc::new(ManualClock::new(0));
        let tls = ServerTls::new(
            Arc::new(PolicyText::default),
            clock.clone(),
            Arc::new(Certificates::default()),
        );
        let mail_host = &name("mail.example.com");
        let faults = [
            HandshakeError::NoCertificate,
            HandshakeError::Policy(InvalidPolicy::Floor),
        ];
        let almost = Duration::from_secs(1);
        for (elapsed, expected) in [
            (Duration::ZERO, true),
            (TLS_FAULT_LOG_INTERVAL - almost, false),
            (almost, true),
        ] {
            clock.elapse(elapsed);
            // The last one does not hide the next.
            for serves in [
                Serves::Https,
                Serves::Smtp { mail_host },
                Serves::Imap { mail_host },
                Serves::Submission { mail_host },
            ] {
                for fault in &faults {
                    let is_logged = tls.is_fault_to_log(serves, fault);
                    assert_eq!(is_logged, expected, "{serves:?}: {fault}");
                    assert!(!tls.is_fault_to_log(serves, fault), "{serves:?}: {fault}");
                }
            }
        }
    }

    #[test]
    fn what_a_peer_does_is_no_fault_of_the_server() {
        let tls = ServerTls::new(
            Arc::new(PolicyText::default),
            Arc::new(ManualClock::new(0)),
            Arc::new(Certificates::default()),
        );
        for error in [
            HandshakeError::NoName,
            HandshakeError::UnknownName,
            HandshakeError::NoChallenge,
            HandshakeError::TimedOut,
            HandshakeError::Failed(io::ErrorKind::UnexpectedEof.into()),
        ] {
            assert!(!tls.is_fault_to_log(Serves::Https, &error), "{error}");
        }
    }
}
