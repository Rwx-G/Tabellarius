//! What `tabellarius admin outbound` prints.

use std::fmt::{self, Display, Formatter};

use tabellarius_admin::{OutboundEnabled, OutboundStatus};
use tabellarius_types::limits::OUTBOUND_IPV6_CHECK_INTERVAL;
use tabellarius_types::utc::Utc;

use crate::admin_client::OneLine;

/// Whether mail may leave, and from where.
pub(crate) struct Status<'a>(pub(crate) &'a OutboundStatus);

impl Display for Status<'_> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let status = self.0;
        if status.is_on {
            writeln!(formatter, "outbound mail  on")?;
        } else if let Some(why) = &status.why_off {
            writeln!(formatter, "outbound mail  off: {}", OneLine(why))?;
        } else {
            writeln!(
                formatter,
                "outbound mail  off: `tabellarius admin outbound enable` turns it on"
            )?;
        }
        write_overridden(formatter, &status.overridden)?;
        let sources = &status.sources;
        write_source(formatter, "IPv4", sources.ipv4)?;
        write_source(formatter, "IPv6", sources.ipv6)?;
        let ipv6 = &status.ipv6;
        match (&ipv6.address, &ipv6.why_not) {
            (Some(address), _) => writeln!(formatter, "use of IPv6    yes, from {address}")?,
            (None, why_not) => {
                let why_not = why_not.as_deref().unwrap_or("the server does not say why");
                writeln!(formatter, "use of IPv6    no: {}", OneLine(why_not))?;
            }
        }
        match ipv6.looked_at_unix_ms {
            Some(at) => writeln!(formatter, "last look      {}", Utc(at))?,
            None => writeln!(formatter, "last look      none yet")?,
        }
        match &ipv6.unanswered {
            Some(reason) => writeln!(formatter, "               no answer: {}", OneLine(reason)),
            None => Ok(()),
        }
    }
}

fn write_overridden(formatter: &mut Formatter<'_>, overridden: &[String]) -> fmt::Result {
    if overridden.is_empty() {
        return Ok(());
    }
    let names = overridden.join(", ");
    writeln!(formatter, "overridden     {}", OneLine(&names))
}

fn write_source(
    formatter: &mut Formatter<'_>,
    family: &str,
    source: Option<impl Display>,
) -> fmt::Result {
    match source {
        Some(address) => writeln!(formatter, "source {family}    {address}"),
        None => writeln!(formatter, "source {family}    the one the host chooses"),
    }
}

/// What the server answers once mail may leave.
pub(crate) struct Enabled<'a>(pub(crate) &'a OutboundEnabled);

impl Display for Enabled<'_> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        writeln!(formatter, "mail may leave the server")?;
        write_overridden(formatter, &self.0.overridden)?;
        if self.0.leaves_ipv6_out {
            writeln!(
                formatter,
                "IPv6 is left out, since its reverse DNS did not pass: the server looks again now and every {} minutes, and uses it once it is right",
                OUTBOUND_IPV6_CHECK_INTERVAL.as_secs() / 60
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_admin::{Ipv6View, OutboundSources};

    use super::*;

    #[test]
    fn the_status_says_what_is_overridden_and_why_ipv6_is_not_used() {
        let status = OutboundStatus {
            is_on: true,
            why_off: None,
            overridden: vec!["dnssec".to_owned(), "clock".to_owned()],
            sources: OutboundSources {
                ipv4: "192.0.2.25".parse().ok(),
                ipv6: None,
            },
            ipv6: Ipv6View {
                address: None,
                why_not: Some("no \u{1b}PTR".to_owned()),
                unanswered: Some("nobody".to_owned()),
                looked_at_unix_ms: Some(0),
            },
        };
        assert_eq!(
            Status(&status).to_string(),
            format!(
                "\
outbound mail  on
overridden     dnssec, clock
source IPv4    192.0.2.25
source IPv6    the one the host chooses
use of IPv6    no: no \\u{{1b}}PTR
last look      {}
               no answer: nobody
",
                Utc(0)
            )
        );
        let status = OutboundStatus {
            is_on: false,
            overridden: Vec::new(),
            ipv6: Ipv6View {
                address: "2001:db8::25".parse().ok(),
                why_not: None,
                unanswered: None,
                looked_at_unix_ms: None,
            },
            ..status
        };
        assert_eq!(
            Status(&status).to_string(),
            "\
outbound mail  off: `tabellarius admin outbound enable` turns it on
source IPv4    192.0.2.25
source IPv6    the one the host chooses
use of IPv6    yes, from 2001:db8::25
last look      none yet
"
        );
        let status = OutboundStatus {
            why_off: Some("an address was refused".to_owned()),
            ..status
        };
        let shown = Status(&status).to_string();
        assert!(shown.starts_with("outbound mail  off: an address was refused\n"));
    }

    #[test]
    fn a_reverse_dns_of_ipv6_that_did_not_pass_is_told_once_mail_may_leave() {
        let mut enabled = OutboundEnabled {
            overridden: Vec::new(),
            leaves_ipv6_out: false,
        };
        assert_eq!(Enabled(&enabled).to_string(), "mail may leave the server\n");
        enabled.leaves_ipv6_out = true;
        let told = Enabled(&enabled).to_string();
        assert!(told.contains("IPv6 is left out"), "{told}");
        let minutes = OUTBOUND_IPV6_CHECK_INTERVAL.as_secs() / 60;
        assert!(told.contains(&format!("every {minutes} minutes")), "{told}");
    }
}
