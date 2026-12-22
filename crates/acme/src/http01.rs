//! The answers to the HTTP-01 challenges in progress.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The answers to the HTTP-01 challenges in progress, by token, which port
/// 80 serves (RFC 8555, section 8.3).
#[derive(Default)]
pub struct HttpChallenges(Mutex<HashMap<String, String>>);

impl HttpChallenges {
    /// The answer to the challenge of `token`, while it is in progress.
    pub fn get(&self, token: &str) -> Option<String> {
        self.lock().get(token).cloned()
    }

    /// Answers the challenge of `token` with `response` until the value
    /// returned is dropped.
    pub fn answer(self: &Arc<Self>, token: &str, response: &str) -> HttpAnswer {
        self.lock().insert(token.to_owned(), response.to_owned());
        HttpAnswer {
            challenges: Arc::clone(self),
            token: token.to_owned(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, String>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// An HTTP-01 challenge being answered, until it is dropped.
#[must_use = "the challenge is answered only while this is held"]
pub struct HttpAnswer {
    challenges: Arc<HttpChallenges>,
    token: String,
}

impl Drop for HttpAnswer {
    fn drop(&mut self) {
        self.challenges.lock().remove(&self.token);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_challenge_is_answered_while_it_is_in_progress() {
        let challenges = Arc::new(HttpChallenges::default());
        let held = challenges.answer("token", "response");
        assert_eq!(challenges.get("token").as_deref(), Some("response"));
        assert_eq!(challenges.get("other"), None);
        drop(held);
        assert_eq!(challenges.get("token"), None);
    }
}
