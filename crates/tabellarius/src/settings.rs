//! The settings registry of the binary (AD-23): every setting of this
//! build. The crate a setting configures declares it and joins here, in
//! the change that adds it, with a struct of the handles of its section;
//! the settings of the server process itself are declared below.

use std::time::Duration;

use tabellarius_config::{
    Handle, Range, Setting, SettingsBuilder, SettingsRegistry, SettingsRegistryError,
};
use tabellarius_types::limits::{DRAIN_DEADLINE_DEFAULT, DRAIN_DEADLINE_MAX, DRAIN_DEADLINE_MIN};

const DRAIN_DEADLINE: Setting<Duration> = Setting {
    key: "server.drain_deadline",
    reason: "how long a stop lets the work under way end: a short restart cuts more of it",
    default: DRAIN_DEADLINE_DEFAULT,
    bounds: Range {
        min: DRAIN_DEADLINE_MIN,
        max: DRAIN_DEADLINE_MAX,
    },
    needs_restart: false,
    weakens_security: false,
    public: false,
};

/// The `server` section: the settings of the process itself.
pub(crate) struct ServerSettings {
    /// How long a stop may take, the close of the store included, read when
    /// it begins.
    pub(crate) drain_deadline: Handle<Duration>,
}

impl ServerSettings {
    pub(crate) fn register(settings: &mut SettingsBuilder) -> Self {
        Self {
            drain_deadline: settings.register(DRAIN_DEADLINE),
        }
    }
}

/// Every setting of a build, with the handles of each section.
pub(crate) struct Sections {
    pub(crate) registry: SettingsRegistry,
    pub(crate) server: ServerSettings,
}

/// Every setting of this build.
pub(crate) fn assemble() -> Result<Sections, SettingsRegistryError> {
    let mut settings = SettingsBuilder::default();
    let server = ServerSettings::register(&mut settings);
    Ok(Sections {
        registry: settings.build()?,
        server,
    })
}
