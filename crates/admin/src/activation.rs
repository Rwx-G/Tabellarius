//! Activation links: reset the password of an account, and set one with a
//! link.

use std::fmt;
use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRequest, Request, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize, Serializer};
use tabellarius_auth::{
    ActivationError, ActivationLink, CurrentPassword, IssueError, Password, PrincipalType,
    Unavailable,
};
use tabellarius_directory::Refusal;
use tabellarius_http::{problem, problem_with};
use tabellarius_types::actor::Origin;
use zeroize::Zeroizing;

use crate::accounts::{AddressView, PathAccount};
use crate::domains::{Body, acting, refusal};
use crate::failure::{Refused, store_failure};
use crate::{Admin, LocalPeer};

/// A text nobody else is to see: wiped on drop, and not shown by `Debug`.
///
/// ```
/// let secret = tabellarius_admin::SecretText::from("a secret".to_owned());
/// assert_eq!(format!("{secret:?}"), "SecretText(..)");
/// ```
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(from = "String")]
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    /// The text: to be hashed, or shown to its holder.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretText {
    fn from(text: String) -> Self {
        Self(Zeroizing::new(text))
    }
}

impl From<SecretText> for String {
    fn from(SecretText(mut text): SecretText) -> Self {
        std::mem::take(&mut *text)
    }
}

/// Hands the text itself over: a copy would be wiped by nobody.
impl Serialize for SecretText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.expose())
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretText(..)")
    }
}

/// An Activation link that was just issued. No other answer ever holds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedLink {
    /// The link, for the holder of the account.
    pub url: SecretText,
    /// When it stops working (UTC Unix milliseconds).
    pub expires_at_unix_ms: i64,
}

impl IssuedLink {
    /// `link` on the mail host the server has now.
    pub(crate) fn new(admin: &Admin, link: &ActivationLink) -> Self {
        let snapshot = admin.directory.snapshot();
        let mut url = link.url(snapshot.hosts().mail_host());
        Self {
            url: std::mem::take(&mut *url).into(),
            expires_at_unix_ms: link.expires_at_unix_ms,
        }
    }
}

/// The body that resets the password of an account. The answer is a
/// [`PasswordResetIssued`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordReset {
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
    /// Whether the password it has stops working at once, rather than when
    /// the link is used.
    #[serde(default)]
    pub revoke_password: bool,
}

/// The link the holder of an account sets a password with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordResetIssued {
    /// The primary address of the account.
    pub address: AddressView,
    /// The link, in the place of any earlier one.
    pub activation_link: IssuedLink,
    /// Whether the password it had stopped working. It works until the link
    /// is used otherwise.
    pub password_revoked: bool,
    /// How many App passwords the account has, which this left alone.
    #[serde(default)]
    pub app_passwords: usize,
}

/// The body that sets a password with an Activation link. The answer is an
/// [`Activated`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Activation {
    /// The link, or its token alone.
    pub link: SecretText,
    /// The password its holder chose.
    pub password: SecretText,
}

/// The member of the problem that refuses a password: the codes of every rule
/// it breaks ([`PasswordRule::code`](tabellarius_auth::PasswordRule::code)).
pub const BROKEN_RULES_MEMBER: &str = "rules";

/// The account whose password was set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activated {
    /// Its primary address; none when the account was destroyed meanwhile.
    pub address: Option<AddressView>,
}

/// A JSON body with a secret: what is wrong with it is told without a word of
/// it, where [`Body`] may quote a value.
pub(crate) struct SecretBody<T>(T);

impl<S: Send + Sync, T: serde::de::DeserializeOwned> FromRequest<S> for SecretBody<T> {
    type Rejection = Refused;

    async fn from_request(request: Request, state: &S) -> Result<Self, Refused> {
        match Json::from_request(request, state).await {
            Ok(Json(body)) => Ok(Self(body)),
            Err(rejection) => Err(Refused::because(
                rejection.status(),
                "the body is not the document this route takes".to_owned(),
            )),
        }
    }
}

/// `body` as an answer no cache keeps.
pub(crate) fn not_stored(body: impl Serialize) -> Response {
    let mut response = Json(body).into_response();
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The answer when credentials cannot be read or written.
pub(crate) fn unavailable(error: &Unavailable, what: &str) -> Response {
    if let Unavailable::Store(error) = error {
        return store_failure(error, what);
    }
    let error: &(dyn std::error::Error + 'static) = error;
    tracing::error!(error, "{what}");
    problem(
        StatusCode::INTERNAL_SERVER_ERROR,
        Some(&format!("{what}; the log of the server says why")),
    )
}

pub(crate) async fn reset_password(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathAccount(address): PathAccount,
    headers: HeaderMap,
    Body(PasswordReset {
        reason,
        revoke_password,
    }): Body<PasswordReset>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, reason)?;
    let account = admin
        .directory
        .snapshot()
        .account_at(&address)
        .map(|(id, _)| id);
    let Some(account) = account else {
        return Ok(refusal(&Refusal::NoSuchAccount { address }));
    };
    let current = if revoke_password {
        CurrentPassword::Revoked
    } else {
        CurrentPassword::Kept
    };
    // Read first: a link that was issued is not lost to a failure of this.
    let app_passwords = match admin.auth.app_passwords(&admin.store, account).await {
        Ok(listed) => listed.len(),
        Err(error) => return Ok(store_failure(&error, "no link was issued")),
    };
    let issued = admin
        .auth
        .issue_link(&admin.store, account, current, actor, Origin::Administrator)
        .await;
    Ok(match issued {
        Ok(link) => not_stored(PasswordResetIssued {
            address: (&address).into(),
            activation_link: IssuedLink::new(&admin, &link),
            password_revoked: revoke_password,
            app_passwords,
        }),
        Err(IssueError::NoAccount) => refusal(&Refusal::NoSuchAccount { address }),
        Err(error @ IssueError::Closed) => problem(StatusCode::CONFLICT, Some(&error.to_string())),
        Err(IssueError::Unavailable(error)) => unavailable(&error, "no link was issued"),
    })
}

/// Whoever holds a link acts for its account, not for the server: the entry
/// of the audit log names the local peer that brought it.
pub(crate) async fn activate(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    SecretBody(Activation { link, password }): SecretBody<Activation>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, None)?;
    let password = Password::new(password.into());
    let activated = admin
        .auth
        .activate(
            &admin.store,
            link.expose(),
            &password,
            PrincipalType::User,
            actor,
            Origin::User,
        )
        .await;
    Ok(match activated {
        Ok(account) => {
            let snapshot = admin.directory.snapshot();
            let address = snapshot
                .account(account)
                .map(|found| (&found.address).into());
            Json(Activated { address }).into_response()
        }
        Err(ActivationError::Password(broken)) => {
            let rules: Vec<_> = broken.rules().iter().map(|rule| rule.code()).collect();
            problem_with(
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(&broken.to_string()),
                [(BROKEN_RULES_MEMBER.to_owned(), rules.into())]
                    .into_iter()
                    .collect(),
            )
        }
        Err(error @ ActivationError::LinkRefused) => {
            problem(StatusCode::UNPROCESSABLE_ENTITY, Some(&error.to_string()))
        }
        Err(error @ ActivationError::Busy) => {
            problem(StatusCode::SERVICE_UNAVAILABLE, Some(&error.to_string()))
        }
        Err(ActivationError::Unavailable(error)) => {
            unavailable(&error, "it is not known whether the password was set")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where the text written to it was.
    #[derive(Default)]
    struct WrittenFrom(Vec<*const u8>);

    impl fmt::Write for WrittenFrom {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.0.push(text.as_ptr());
            Ok(())
        }
    }

    struct Serialized<'a>(&'a SecretText);

    impl fmt::Display for Serialized<'_> {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.serialize(formatter)
        }
    }

    #[test]
    fn a_secret_is_serialized_from_the_memory_that_is_wiped() {
        let secret = SecretText::from("a secret".to_owned());
        let mut written = WrittenFrom::default();
        fmt::write(&mut written, format_args!("{}", Serialized(&secret))).expect("written");
        assert_eq!(written.0, [secret.expose().as_ptr()]);
    }
}
