//! What a setting declares, and the registry of all of them.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use tabellarius_types::limits::SETTING_KEY_MAX_BYTES;

use crate::secret::{SecretHandle, SecretSetting};
use crate::value::{Kind, Refusal, SettingType, Value, accept};

/// The registration of a setting: everything about it that is not its
/// value. The crate it configures declares it as a constant and registers
/// it with [`SettingsBuilder::register`].
///
/// The values set go to the audit log in clear, where they outlive the
/// setting, unless it is [`Setting::personal`]. One that is a secret is a
/// [`SecretSetting`].
#[derive(Clone, Copy, Debug)]
pub struct Setting<T: SettingType> {
    /// Its name: at least two snake_case words joined by dots, the first
    /// naming the section (`server.drain_deadline`).
    pub key: &'static str,
    /// Why it exists: what a single default cannot serve.
    pub reason: &'static str,
    /// The value in use until an Operator sets one, safe by itself.
    pub default: T::Default,
    /// The values allowed.
    pub bounds: T::Bounds,
    /// Whether a new value waits for the next start.
    pub needs_restart: bool,
    /// Whether a change can weaken the security of the server: its audit
    /// entries are marked, and lists point it out.
    pub weakens_security: bool,
    /// Whether signed-out pages may show its value.
    pub public: bool,
    /// Whether its value is about a person: neither the audit log nor a
    /// message then holds one.
    pub personal: bool,
}

/// The value of a setting, live: each reading gives the value in use at
/// that moment. A service keeps the handles of its section and reads them
/// when it needs them, never the table.
#[derive(Debug)]
pub struct Handle<T>(Arc<RwLock<T>>);

impl<T> Clone for Handle<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T: Clone> Handle<T> {
    /// The value in use.
    pub fn get(&self) -> T {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Why the settings registry was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SettingsRegistryError {
    /// The key is not two snake_case words or more joined by dots, or is
    /// longer than [`SETTING_KEY_MAX_BYTES`].
    #[error("`{key}` is not a key: snake_case words joined by dots, a section first")]
    Key {
        /// The key.
        key: &'static str,
    },
    /// Two settings have one key.
    #[error("{key} is registered twice")]
    Duplicate {
        /// The key.
        key: &'static str,
    },
    /// No reason to exist.
    #[error("{key} gives no reason to exist")]
    NoReason {
        /// The key.
        key: &'static str,
    },
    /// About a person, and shown to anyone.
    #[error("{key} is about a person and cannot be public")]
    PersonalAndPublic {
        /// The key.
        key: &'static str,
    },
    /// The bounds allow nothing, or more than a value can be.
    #[error("{key} has bounds no value can have")]
    Bounds {
        /// The key.
        key: &'static str,
    },
    /// The default is not a value the setting accepts.
    #[error("the default of {key} is refused: {refusal}")]
    Default {
        /// The key.
        key: &'static str,
        /// Why.
        refusal: Refusal,
    },
}

/// A registered setting, its type erased.
pub(crate) trait Slot: Send + Sync {
    fn key(&self) -> &'static str;
    fn reason(&self) -> &'static str;
    fn kind(&self) -> Kind;
    fn needs_restart(&self) -> bool;
    fn weakens_security(&self) -> bool;
    fn public(&self) -> bool;
    fn personal(&self) -> bool;
    fn default(&self) -> Value;
    fn bounds(&self) -> String;
    fn has_sound_bounds(&self) -> bool;
    /// Refuses a value of another type or out of bounds.
    fn check(&self, value: &Value) -> Result<(), Refusal>;
    /// The value in use.
    fn current(&self) -> Value;
    /// Puts `value`, which [`Slot::check`] accepts, in use.
    fn publish(&self, value: &Value);
}

struct Registered<T: SettingType> {
    setting: Setting<T>,
    current: Handle<T>,
}

impl<T: SettingType> Slot for Registered<T> {
    fn key(&self) -> &'static str {
        self.setting.key
    }

    fn reason(&self) -> &'static str {
        self.setting.reason
    }

    fn kind(&self) -> Kind {
        T::KIND
    }

    fn needs_restart(&self) -> bool {
        self.setting.needs_restart
    }

    fn weakens_security(&self) -> bool {
        self.setting.weakens_security
    }

    fn public(&self) -> bool {
        self.setting.public
    }

    fn personal(&self) -> bool {
        self.setting.personal
    }

    fn default(&self) -> Value {
        T::from_default(self.setting.default).to_value()
    }

    fn bounds(&self) -> String {
        T::describe(&self.setting.bounds)
    }

    fn has_sound_bounds(&self) -> bool {
        T::is_sound(&self.setting.bounds)
    }

    fn check(&self, value: &Value) -> Result<(), Refusal> {
        accept::<T>(value, &self.setting.bounds).map(drop)
    }

    fn current(&self) -> Value {
        self.current.get().to_value()
    }

    fn publish(&self, value: &Value) {
        if let Ok(value) = accept::<T>(value, &self.setting.bounds) {
            *self
                .current
                .0
                .write()
                .unwrap_or_else(PoisonError::into_inner) = value;
        }
    }
}

/// Assembles a [`SettingsRegistry`].
///
/// ```
/// use tabellarius_config::{Range, Setting, SettingsBuilder};
///
/// let mut settings = SettingsBuilder::default();
/// let retries = settings.register(Setting::<i64> {
///     key: "example.retries",
///     reason: "how often a slow peer is asked again depends on the peer",
///     default: 3,
///     bounds: Range { min: 0, max: 10 },
///     needs_restart: false,
///     weakens_security: false,
///     public: false,
///     personal: false,
/// });
/// settings.build().expect("a valid registration");
/// assert_eq!(retries.get(), 3);
/// ```
#[derive(Default)]
pub struct SettingsBuilder {
    slots: Vec<Box<dyn Slot>>,
    secrets: Vec<SecretSlot>,
}

/// A registered secret.
pub(crate) struct SecretSlot {
    pub(crate) secret: SecretSetting,
    pub(crate) handle: SecretHandle,
}

impl SettingsBuilder {
    /// Adds `setting` and returns its handle, which gives the default until
    /// [`Settings::load`](crate::Settings::load) reads the stored value.
    pub fn register<T: SettingType>(&mut self, setting: Setting<T>) -> Handle<T> {
        let current = Handle(Arc::new(RwLock::new(T::from_default(setting.default))));
        self.slots.push(Box::new(Registered {
            setting,
            current: current.clone(),
        }));
        current
    }

    /// Adds `secret` and returns its handle, which gives none until
    /// [`Settings::load`](crate::Settings::load) opens the stored one.
    pub fn register_secret(&mut self, secret: SecretSetting) -> SecretHandle {
        let handle = SecretHandle::new();
        self.secrets.push(SecretSlot {
            secret,
            handle: handle.clone(),
        });
        handle
    }

    /// The registry, or the first rule a registration breaks.
    pub fn build(self) -> Result<SettingsRegistry, SettingsRegistryError> {
        let mut slots = BTreeMap::new();
        for slot in self.slots {
            let key = slot.key();
            check_words(key, slot.reason())?;
            if slot.personal() && slot.public() {
                return Err(SettingsRegistryError::PersonalAndPublic { key });
            }
            if !slot.has_sound_bounds() {
                return Err(SettingsRegistryError::Bounds { key });
            }
            // Through its text form, as a stored value is read.
            let default = slot.default();
            Value::parse(slot.kind(), &default.to_string())
                .and_then(|_| slot.check(&default))
                .map_err(|refusal| SettingsRegistryError::Default { key, refusal })?;
            if slots.insert(key, slot).is_some() {
                return Err(SettingsRegistryError::Duplicate { key });
            }
        }
        let mut secrets = BTreeMap::new();
        for slot in self.secrets {
            let SecretSetting { key, reason, .. } = slot.secret;
            check_words(key, reason)?;
            if slots.contains_key(key) || secrets.insert(key, slot).is_some() {
                return Err(SettingsRegistryError::Duplicate { key });
            }
        }
        Ok(SettingsRegistry { slots, secrets })
    }
}

/// What the registration of a setting and of a secret have in common.
fn check_words(key: &'static str, reason: &str) -> Result<(), SettingsRegistryError> {
    if !is_key(key) {
        return Err(SettingsRegistryError::Key { key });
    }
    if reason.trim().is_empty() {
        return Err(SettingsRegistryError::NoReason { key });
    }
    Ok(())
}

/// Every setting and secret of a build, valid and each registered once.
pub struct SettingsRegistry {
    pub(crate) slots: BTreeMap<&'static str, Box<dyn Slot>>,
    pub(crate) secrets: BTreeMap<&'static str, SecretSlot>,
}

fn is_key(key: &str) -> bool {
    let is_word = |word: &str| {
        !word.is_empty()
            && word
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    };
    let is_name = |name: &str| {
        name.starts_with(|first: char| first.is_ascii_lowercase()) && name.split('_').all(is_word)
    };
    key.len() <= SETTING_KEY_MAX_BYTES && key.contains('.') && key.split('.').all(is_name)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::value::{Range, TextBounds};

    const VALID: Setting<i64> = Setting {
        key: "test.number",
        reason: "the tests need one",
        default: 5,
        bounds: Range { min: 0, max: 9 },
        needs_restart: false,
        weakens_security: false,
        public: false,
        personal: false,
    };

    fn refused<T: SettingType>(setting: Setting<T>) -> SettingsRegistryError {
        let mut builder = SettingsBuilder::default();
        builder.register(setting);
        builder.build().err().expect("refused")
    }

    #[test]
    fn a_key_is_dotted_snake_case() {
        for key in ["a.b", "server.drain_deadline", "smtp.inbound.max_size2"] {
            assert!(is_key(key), "{key}");
        }
        let long = format!("a.{}", "b".repeat(SETTING_KEY_MAX_BYTES));
        for key in [
            "", "server", "server.", ".server", "a..b", "a.B", "a.b-c", "a.b_", "a._b", "a.b__c",
            "a.2b", "a. b", &long,
        ] {
            assert!(!is_key(key), "{key}");
        }
    }

    #[test]
    fn an_invalid_registration_is_refused() {
        let key = VALID.key;
        assert_eq!(
            refused(Setting {
                key: "Number",
                ..VALID
            }),
            SettingsRegistryError::Key { key: "Number" }
        );
        assert_eq!(
            refused(Setting {
                reason: " ",
                ..VALID
            }),
            SettingsRegistryError::NoReason { key }
        );
        assert_eq!(
            refused(Setting {
                public: true,
                personal: true,
                ..VALID
            }),
            SettingsRegistryError::PersonalAndPublic { key }
        );
        assert_eq!(
            refused(Setting {
                bounds: Range { min: 9, max: 0 },
                ..VALID
            }),
            SettingsRegistryError::Bounds { key }
        );
        assert!(matches!(
            refused(Setting {
                default: 10,
                ..VALID
            }),
            SettingsRegistryError::Default {
                key: "test.number",
                refusal: Refusal::OutOfBounds { .. }
            }
        ));
        let mut twice = SettingsBuilder::default();
        twice.register(VALID);
        twice.register(VALID);
        assert_eq!(
            twice.build().err(),
            Some(SettingsRegistryError::Duplicate { key })
        );
    }

    #[test]
    fn a_secret_is_registered_under_the_rules_of_a_setting() {
        const SECRET: SecretSetting = SecretSetting {
            key: "test.secret",
            reason: "the tests need one",
            allows: |text| !text.is_empty(),
            allowed: || "any text".to_owned(),
        };
        let refused = |secrets: &[SecretSetting]| {
            let mut builder = SettingsBuilder::default();
            builder.register(VALID);
            for secret in secrets {
                assert!(builder.register_secret(*secret).get().is_none());
            }
            builder.build().err()
        };
        assert_eq!(refused(&[SECRET]), None);
        let key = SECRET.key;
        let duplicate = Some(SettingsRegistryError::Duplicate { key });
        assert_eq!(refused(&[SECRET, SECRET]), duplicate);
        let named = |key| SecretSetting { key, ..SECRET };
        let key = VALID.key;
        let duplicate = Some(SettingsRegistryError::Duplicate { key });
        assert_eq!(refused(&[named(key)]), duplicate);
        let key = "Secret";
        let not_a_key = Some(SettingsRegistryError::Key { key });
        assert_eq!(refused(&[named(key)]), not_a_key);
    }

    #[test]
    fn a_value_its_text_form_cannot_write_is_refused() {
        let text = |default, most| Setting::<String> {
            key: "test.text",
            reason: VALID.reason,
            default,
            bounds: TextBounds::max_bytes(most),
            needs_restart: false,
            weakens_security: false,
            public: false,
            personal: false,
        };
        assert!(matches!(
            refused(text("two\nlines", 100)),
            SettingsRegistryError::Default { .. }
        ));
        assert!(matches!(
            refused(text("", usize::MAX)),
            SettingsRegistryError::Bounds { .. }
        ));
        let duration = |default, min| Setting::<Duration> {
            key: "test.duration",
            reason: VALID.reason,
            default,
            bounds: Range {
                min,
                max: Duration::from_secs(1),
            },
            needs_restart: false,
            weakens_security: false,
            public: false,
            personal: false,
        };
        assert!(matches!(
            refused(duration(Duration::from_micros(1500), Duration::ZERO)),
            SettingsRegistryError::Default { .. }
        ));
        assert!(matches!(
            refused(duration(Duration::from_millis(1), Duration::from_nanos(1))),
            SettingsRegistryError::Bounds { .. }
        ));
    }
}
