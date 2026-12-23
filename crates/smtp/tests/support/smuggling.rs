//! What a server may take for the end of a message, for the tests of the
//! session and those of the end-to-end harness.

/// Each was published as a way to have a second message read out of the first:
/// SEC Consult, "SMTP Smuggling" (2023-12-18), with the forms its tools and
/// later advisories try.
pub const SMUGGLING: &[&str] = &[
    "\n.\n",
    "\n.\r\n",
    "\r.\r",
    "\r.\n",
    "\r.\r\n",
    "\n.\r",
    "\r\n.\n",
    "\r\n.\r",
    "\r\r\n.\r\n",
    "\r\n.\r\r\n",
    "\r\r\n.\r\r\n",
    "\n\n.\r\n",
    "\r\n\n.\n",
];

/// Who the second message says it is from.
pub const SMUGGLED_SENDER: &str = "admin@example.org";

/// A message, `end`, and a second one for `recipient` that only a server
/// fooled by it sees.
pub fn smuggled(end: &str, recipient: &str) -> String {
    format!(
        "Subject: a\r\n\r\na{end}MAIL FROM:<{SMUGGLED_SENDER}>\r\nRCPT TO:<{recipient}>\r\n\
         DATA\r\nSubject: b\r\n\r\nb\r\n.\r\n"
    )
}
