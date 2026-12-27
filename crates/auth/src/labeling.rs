//! The session in which the sample of the Shadow mode is labeled, and the link
//! that opens it.
//!
//! No Administrator has an account to sign in with yet. Whoever may use the
//! admin socket has a link made there, and the browser that follows it gets a
//! session that opens the labeling and nothing else. There is one link and one
//! session at most, both in memory alone: a restart ends them.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tabellarius_crypto::{MAC_TAG_LEN, MacKey, RandomToken};
use tabellarius_store::ShadowMark;
use tabellarius_types::Clock;
use tabellarius_types::actor::Principal;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::limits::{LABELING_IDLE_TIMEOUT, LABELING_LINK_LIFE, LABELING_SESSION_LIFE};

use crate::hashing::Unavailable;

/// A link that was just made, for the one time it is shown. Nothing formats its
/// token, which is wiped on drop.
pub struct LabelingLink {
    token: RandomToken,
    /// When it stops working (UTC Unix milliseconds).
    pub expires_at_unix_ms: i64,
}

impl LabelingLink {
    /// What opens the session.
    pub fn token(&self) -> &str {
        self.token.expose()
    }
}

/// A session that was just opened, for the browser that has it from then on.
/// Nothing formats its token, which is wiped on drop.
pub struct OpenedLabeling {
    token: RandomToken,
    /// The session.
    pub session: LabelingSession,
}

impl OpenedLabeling {
    /// What the browser shows with each request.
    pub fn token(&self) -> &str {
        self.token.expose()
    }
}

/// The session a request is from.
#[derive(Clone, Debug, PartialEq)]
pub struct LabelingSession {
    /// Who had the link made.
    pub principal: Principal,
    /// Its number, which no other session of this process has.
    pub number: u64,
    /// The sample that is labeled: with another one, the session is over.
    pub sample: ShadowMark,
    /// How long it lasts if nothing is done.
    pub idle_left: Duration,
    /// How long it lasts whatever is done.
    pub left: Duration,
}

struct Link {
    tag: [u8; MAC_TAG_LEN],
    principal: Principal,
    sample: ShadowMark,
    made_at: Duration,
}

struct Session {
    tag: [u8; MAC_TAG_LEN],
    principal: Principal,
    number: u64,
    sample: ShadowMark,
    opened_at: Duration,
    used_at: Duration,
}

impl Session {
    /// What is left of it at `now`, if anything is.
    fn at(&self, now: Duration) -> Option<LabelingSession> {
        let left = |since: Duration, life: Duration| {
            let left = life.saturating_sub(now.saturating_sub(since));
            (!left.is_zero()).then_some(left)
        };
        let whole = left(self.opened_at, LABELING_SESSION_LIFE)?;
        Some(LabelingSession {
            principal: self.principal,
            number: self.number,
            sample: self.sample.clone(),
            idle_left: left(self.used_at, LABELING_IDLE_TIMEOUT)?.min(whole),
            left: whole,
        })
    }
}

#[derive(Default)]
struct Held {
    link: Option<Link>,
    session: Option<Session>,
    /// How many sessions there were.
    opened: u64,
}

/// Holds the link and the session. The tokens are kept as MACs under a key of
/// this process alone, which also has them compared in constant time.
pub struct Labelings {
    clock: Arc<dyn Clock>,
    key: MacKey,
    held: Mutex<Held>,
}

impl fmt::Debug for Labelings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Labelings(..)")
    }
}

impl Labelings {
    /// No link and no session.
    pub fn new(clock: Arc<dyn Clock>) -> Result<Self, Unavailable> {
        Ok(Self {
            clock,
            key: MacKey::ephemeral()?,
            held: Mutex::default(),
        })
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is(&self, token: &str, tag: &[u8]) -> bool {
        self.key.verify(token.as_bytes(), tag).is_ok()
    }

    /// Makes a link for `principal` to label `sample`. It works once, for
    /// [`LABELING_LINK_LIFE`], and the one before does not work any more.
    pub fn issue(
        &self,
        principal: Principal,
        sample: ShadowMark,
    ) -> Result<LabelingLink, Unavailable> {
        let token = RandomToken::generate()?;
        self.held().link = Some(Link {
            tag: self.key.sign(token.expose().as_bytes()),
            principal,
            sample,
            made_at: self.clock.monotonic(),
        });
        let life = milliseconds(LABELING_LINK_LIFE);
        Ok(LabelingLink {
            token,
            expires_at_unix_ms: self.clock.now_unix_ms().saturating_add(life),
        })
    }

    /// Opens a session with the token of a link, which works no more, and ends
    /// the session before. None when the token is not that of a link that works:
    /// nothing changes then, and nothing tells why.
    pub fn redeem(&self, token: &str) -> Result<Option<OpenedLabeling>, Unavailable> {
        // Before the link is used up: this may fail.
        let drawn = RandomToken::generate()?;
        let now = self.clock.monotonic();
        let mut held = self.held();
        let Some(link) = held.link.take_if(|link| {
            now.saturating_sub(link.made_at) < LABELING_LINK_LIFE && self.is(token, &link.tag)
        }) else {
            return Ok(None);
        };
        held.opened += 1;
        let session = Session {
            tag: self.key.sign(drawn.expose().as_bytes()),
            principal: link.principal,
            number: held.opened,
            sample: link.sample,
            opened_at: now,
            used_at: now,
        };
        let opened = session.at(now).map(|session| OpenedLabeling {
            token: drawn,
            session,
        });
        held.session = Some(session);
        Ok(opened)
    }

    /// The session of the browser that shows `token`, while it lasts. Asking
    /// does not make it last longer.
    pub fn session(&self, token: &str) -> Option<LabelingSession> {
        let now = self.clock.monotonic();
        let held = self.held();
        let session = held.session.as_ref()?;
        self.is(token, &session.tag)
            .then(|| session.at(now))
            .flatten()
    }

    /// Has the session `number` last until nothing is done from now on, and
    /// gives it as it is then. None when it is over.
    pub fn used(&self, number: u64) -> Option<LabelingSession> {
        let now = self.clock.monotonic();
        let mut held = self.held();
        let session = held.session.as_mut()?;
        if session.number != number {
            return None;
        }
        session.at(now)?;
        session.used_at = now;
        session.at(now)
    }

    /// Ends the session `number`.
    pub fn end(&self, number: u64) {
        self.held()
            .session
            .take_if(|session| session.number == number);
    }
}

/// Draws the nonce of the scripts of one page.
pub fn page_nonce() -> Result<String, Unavailable> {
    Ok(RandomToken::generate()?.expose().to_owned())
}

#[cfg(test)]
mod tests {
    use tabellarius_types::ManualClock;

    use super::*;

    const WHO: Principal = Principal::LocalPeer { uid: 1_000 };

    fn labelings() -> (Arc<ManualClock>, Labelings) {
        let clock = Arc::new(ManualClock::new(1_000));
        let labelings = Labelings::new(clock.clone()).expect("a key");
        (clock, labelings)
    }

    fn sample() -> ShadowMark {
        ShadowMark::of_no_sample()
    }

    fn opened(labelings: &Labelings) -> OpenedLabeling {
        let link = labelings.issue(WHO, sample()).expect("made");
        let opened = labelings.redeem(link.token()).expect("drawn");
        opened.expect("it works")
    }

    #[test]
    fn a_link_opens_one_session() {
        let (_, labelings) = labelings();
        let link = labelings.issue(WHO, sample()).expect("made");
        let life = i64::try_from(LABELING_LINK_LIFE.as_millis()).expect("short");
        assert_eq!(link.expires_at_unix_ms, 1_000 + life);
        assert!(labelings.redeem("something").expect("drawn").is_none());
        assert!(labelings.session(link.token()).is_none());
        let opened = labelings.redeem(link.token()).expect("drawn");
        let opened = opened.expect("a wrong token did not use it up");
        assert_ne!(opened.token(), link.token());
        assert_eq!(opened.session.principal, WHO);
        assert_eq!(opened.session.sample, sample());
        assert!(labelings.redeem(link.token()).expect("drawn").is_none());
        let session = labelings.session(opened.token());
        assert_eq!(session, Some(opened.session.clone()));
        assert!(labelings.session("").is_none());
    }

    #[test]
    fn a_link_does_not_outlive_its_time_nor_the_next_one() {
        let (clock, labelings) = labelings();
        let millisecond = Duration::from_millis(1);
        let link = labelings.issue(WHO, sample()).expect("made");
        clock.elapse(LABELING_LINK_LIFE);
        assert!(labelings.redeem(link.token()).expect("drawn").is_none());

        let first = labelings.issue(WHO, sample()).expect("made");
        let second = labelings.issue(WHO, sample()).expect("made");
        assert!(labelings.redeem(first.token()).expect("drawn").is_none());
        clock.elapse(LABELING_LINK_LIFE - millisecond);
        assert!(labelings.redeem(second.token()).expect("drawn").is_some());
    }

    #[test]
    fn a_session_ends_when_nothing_is_done() {
        let (clock, labelings) = labelings();
        let millisecond = Duration::from_millis(1);
        let opened = opened(&labelings);
        clock.elapse(LABELING_IDLE_TIMEOUT - millisecond);
        let last = labelings.session(opened.token()).expect("it lasts");
        assert_eq!(last.idle_left, millisecond);
        let used = labelings.used(last.number).expect("it lasts");
        assert_eq!(used.idle_left, LABELING_IDLE_TIMEOUT);
        clock.elapse(LABELING_IDLE_TIMEOUT - millisecond);
        // To ask changes nothing.
        assert!(labelings.session(opened.token()).is_some());
        clock.elapse(millisecond);
        assert!(labelings.session(opened.token()).is_none());
        assert!(labelings.used(last.number).is_none(), "it does not return");
    }

    #[test]
    fn a_session_ends_whatever_is_done() {
        let (clock, labelings) = labelings();
        let opened = opened(&labelings);
        let step = LABELING_IDLE_TIMEOUT / 2;
        let mut passed = Duration::ZERO;
        while passed + step < LABELING_SESSION_LIFE {
            clock.elapse(step);
            passed += step;
            let used = labelings.used(opened.session.number).expect("it lasts");
            assert_eq!(used.left, LABELING_SESSION_LIFE - passed);
            assert!(used.idle_left <= used.left);
        }
        clock.elapse(LABELING_SESSION_LIFE - passed);
        assert!(labelings.session(opened.token()).is_none());
    }

    #[test]
    fn there_is_one_session() {
        let (_, labelings) = labelings();
        let first = opened(&labelings);
        let second = opened(&labelings);
        assert_ne!(first.session.number, second.session.number);
        assert!(labelings.session(first.token()).is_none());
        assert!(labelings.used(first.session.number).is_none());
        labelings.end(first.session.number);
        assert!(labelings.session(second.token()).is_some());
        labelings.end(second.session.number);
        assert!(labelings.session(second.token()).is_none());
    }

    #[test]
    fn a_nonce_is_text_a_policy_can_have_and_never_the_same() {
        let nonce = page_nonce().expect("drawn");
        assert!(nonce.len() >= 22);
        assert!(nonce.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        assert_ne!(nonce, page_nonce().expect("drawn"));
    }
}
