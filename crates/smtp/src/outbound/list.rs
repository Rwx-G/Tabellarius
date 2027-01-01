//! What the copies of List mail say of how to unsubscribe (RFC 2369 and
//! RFC 8058).

use tabellarius_types::host::DomainName;
use tabellarius_types::unsubscribe::{UNSUBSCRIBE_PATH, UnsubscribeToken};

const LINKS: &str = "List-Unsubscribe";
const ONE_CLICK: &str = "List-Unsubscribe-Post";

/// The fields that only this server writes: receivers want one link, and it has
/// to stop the mail here. What the submitter wrote of them is left out.
pub(super) const OWN_FIELDS: &[&str] = &[LINKS, ONE_CLICK];

/// A field of a header: its name, and its value with the end of its line.
pub(super) type Field = (&'static str, String);

/// The fields of the copy whose token is `token`: the link on `web_host`, and the
/// address at `domain`, where its bounces go too.
pub(super) fn fields(
    web_host: &DomainName,
    domain: &DomainName,
    token: &UnsubscribeToken,
) -> [Field; 2] {
    let address = token.local_part();
    [
        (
            LINKS,
            format!(
                " <https://{web_host}{UNSUBSCRIBE_PATH}{token}>,\r\n\t<mailto:{address}@{domain}>\r\n"
            ),
        ),
        (ONE_CLICK, " List-Unsubscribe=One-Click\r\n".to_owned()),
    ]
}
