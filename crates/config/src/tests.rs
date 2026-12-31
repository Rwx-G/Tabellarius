//! Settings over a real store: what a change commits, what a start makes of
//! what is stored.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tabellarius_audit::{AuditFamily, Verification};
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{
    DatabaseName, KeyringFamily, PausePoint, Registry, SequenceFamily, Store, StoreError,
};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::limits::SETTING_TEXT_MAX_BYTES;

use crate::{
    Handle, Ignored, Kind, Outcome, Range, Refusal, SetError, Setting, SettingState, Settings,
    SettingsBuilder, SettingsFamily, SettingsRegistry, Source, TextBounds, Value,
};

#[path = "secret_tests.rs"]
mod secrets;

const AT: i64 = 1_796_515_200_000;
const GLOBAL: DatabaseName = DatabaseName::Global;

const WAIT: Setting<Duration> = Setting {
    key: "test.wait",
    reason: "the tests need a live one",
    default: Duration::from_millis(1500),
    bounds: Range {
        min: Duration::from_secs(1),
        max: Duration::from_secs(30),
    },
    needs_restart: false,
    weakens_security: false,
    public: false,
    personal: false,
};

const SIZE: Setting<i64> = Setting {
    key: "test.size",
    reason: "the tests need one read at the start",
    default: 10,
    bounds: Range { min: 1, max: 100 },
    needs_restart: true,
    weakens_security: false,
    public: false,
    personal: false,
};

const LAX: Setting<bool> = Setting {
    key: "test.lax",
    reason: "the tests need one that weakens something",
    default: false,
    bounds: (),
    needs_restart: false,
    weakens_security: true,
    public: false,
    personal: false,
};

const NAME: Setting<String> = Setting {
    key: "test.name",
    reason: "the tests need a text",
    default: "Example",
    bounds: TextBounds::max_bytes(12),
    needs_restart: false,
    weakens_security: false,
    public: true,
    personal: false,
};

const CONTACT: Setting<String> = Setting {
    key: "test.contact",
    reason: "the tests need one about a person",
    default: "",
    bounds: TextBounds::rule(
        |text| text.is_empty() || text.contains('@'),
        || "nothing, or an address".to_owned(),
    ),
    needs_restart: false,
    weakens_security: false,
    public: false,
    personal: true,
};

/// The handles of the settings above.
struct Handles {
    wait: Handle<Duration>,
    size: Handle<i64>,
    lax: Handle<bool>,
    name: Handle<String>,
    contact: Handle<String>,
}

fn registry() -> (SettingsRegistry, Handles) {
    let mut builder = SettingsBuilder::default();
    let handles = Handles {
        wait: builder.register(WAIT),
        size: builder.register(SIZE),
        lax: builder.register(LAX),
        name: builder.register(NAME),
        contact: builder.register(CONTACT),
    };
    (builder.build().expect("valid"), handles)
}

/// A data directory, removed on drop.
struct Site(PathBuf);

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Site {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("tabellarius-config-{}-{name}", std::process::id()));
        std::fs::create_dir_all(root.join("data")).expect("created");
        Self(root)
    }

    async fn open(&self) -> Arc<Store> {
        let registry = Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .family::<AuditFamily>()
            .family::<SettingsFamily>()
            .build()
            .expect("registry");
        let store = Store::open(
            self.0.join("data"),
            test_master_keys(&self.0.join("credentials")).expect("KEK"),
            Arc::new(registry),
            Arc::new(ManualClock::new(AT)),
        )
        .await
        .expect("opened");
        Arc::new(store)
    }

    /// A store with the settings above, nothing being stored yet.
    async fn start(&self) -> (Arc<Store>, Settings, Handles) {
        let store = self.open().await;
        let (registry, handles) = registry();
        let (settings, ignored) = Settings::load(registry, &store).await.expect("loaded");
        assert_eq!(ignored, []);
        (store, settings, handles)
    }
}

async fn stop(store: Arc<Store>, settings: Settings) {
    settings.finish().await;
    let store = Arc::into_inner(store).expect("the settings let the store go");
    store.close().await.expect("closed");
}

fn peer() -> Actor {
    Actor::new(Principal::LocalPeer { uid: 1000 })
}

async fn set(
    settings: &Settings,
    store: &Arc<Store>,
    key: &str,
    text: &str,
) -> Result<Outcome, SetError> {
    settings.set(store, peer(), AT, key, text).await
}

fn state(settings: &Settings, key: &str) -> SettingState {
    settings
        .list()
        .into_iter()
        .find(|state| state.key == key)
        .expect("listed")
}

/// The changes in the audit log: target, old and new value, whether it is
/// marked.
async fn audited(store: &Store) -> Vec<(String, Option<String>, String, bool)> {
    assert!(matches!(
        tabellarius_audit::verify(store).await.expect("read"),
        Verification::Intact { .. }
    ));
    store
        .read(GLOBAL, |connection| {
            connection
                .prepare(
                    "SELECT target, old_value, new_value, weakens_security
                     FROM audit_entries
                     WHERE action = 'setting.change' AND actor_kind = 'local_peer'
                         AND actor = '1000'
                     ORDER BY position",
                )?
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })?
                .collect()
        })
        .await
        .expect("read")
}

fn entry(
    key: &str,
    old: Option<&str>,
    new: &str,
    marked: bool,
) -> (String, Option<String>, String, bool) {
    (
        key.to_owned(),
        old.map(str::to_owned),
        new.to_owned(),
        marked,
    )
}

async fn log_length(store: &Store) -> usize {
    store.recorded_oplog(GLOBAL).await.expect("read").len()
}

/// What a refusal reads of another setting is what holds once the value is in
/// use: a change under way comes first.
#[tokio::test]
async fn a_refusal_is_asked_for_once_no_other_setting_changes() {
    let site = Site::new("refusal");
    let (store, settings, handles) = site.start().await;
    let turn = settings.turn().await;
    let (asked, was_asked) = tokio::sync::oneshot::channel();
    let refusal = move || {
        asked.send(()).expect("waited for");
        Some("it is taken".to_owned())
    };
    let setting = settings.set_unless(&store, peer(), AT, WAIT.key, "3s", refusal);
    let mut setting = Box::pin(setting);
    let early = tokio::time::timeout(Duration::from_millis(50), &mut setting);
    assert!(early.await.is_err(), "it waits for its turn");
    let mut was_asked = was_asked;
    assert!(was_asked.try_recv().is_err(), "asked too early");
    drop(turn);
    let refused = setting.await.expect_err("refused");
    was_asked.await.expect("asked");
    assert!(matches!(refused, SetError::Against { .. }), "{refused}");
    let told = format!("the setting {} cannot be 3s: it is taken", WAIT.key);
    assert_eq!(refused.to_string(), told);
    assert_eq!(handles.wait.get(), WAIT.default);
    assert_eq!(audited(&store).await, []);
    stop(store, settings).await;
}

#[tokio::test]
async fn a_change_is_stored_audited_and_in_use_at_once() {
    let site = Site::new("change");
    let (store, settings, handles) = site.start().await;
    assert_eq!(handles.wait.get(), WAIT.default);
    assert_eq!(state(&settings, WAIT.key).source, Source::Default);
    let before = log_length(&store).await;

    let mut changes = settings.changes();
    let outcome = set(&settings, &store, WAIT.key, "3000ms")
        .await
        .expect("set");
    assert!(changes.has_changed().expect("open"), "told of the change");
    changes.mark_unchanged();
    let three = Value::Duration(Duration::from_secs(3));
    assert_eq!(
        outcome,
        Outcome::Changed {
            old: Value::Duration(WAIT.default),
            new: three.clone(),
            at_next_start: false,
        }
    );
    assert_eq!(handles.wait.get(), Duration::from_secs(3));
    let shown = state(&settings, WAIT.key);
    assert_eq!(shown.value, three);
    assert_eq!(shown.source, Source::Stored);
    assert_eq!(log_length(&store).await, before + 2, "the op and its entry");
    let changes = [entry(WAIT.key, None, "3s", false)];
    assert_eq!(audited(&store).await, changes);

    stop(store, settings).await;
    let (store, settings, handles) = site.start().await;
    assert_eq!(handles.wait.get(), Duration::from_secs(3));
    assert_eq!(state(&settings, WAIT.key).source, Source::Stored);
    assert_eq!(audited(&store).await, changes);
    stop(store, settings).await;
}

#[tokio::test]
async fn a_setting_that_needs_a_restart_waits_for_it() {
    let site = Site::new("restart");
    let (store, settings, handles) = site.start().await;
    let outcome = set(&settings, &store, SIZE.key, "20").await.expect("set");
    assert!(matches!(
        outcome,
        Outcome::Changed {
            at_next_start: true,
            ..
        }
    ));
    assert_eq!(handles.size.get(), 10);
    let shown = state(&settings, SIZE.key);
    assert_eq!(shown.value, Value::Integer(10));
    assert_eq!(shown.source, Source::Default);
    assert_eq!(shown.at_next_start, Some(Value::Integer(20)));
    assert_eq!(
        set(&settings, &store, SIZE.key, "20").await.expect("set"),
        Outcome::Unchanged {
            value: Value::Integer(20),
            at_next_start: true,
        }
    );

    // Back to the value in use: nothing is left to wait for.
    let outcome = set(&settings, &store, SIZE.key, "10").await.expect("set");
    assert!(matches!(
        outcome,
        Outcome::Changed {
            at_next_start: false,
            ..
        }
    ));
    let shown = state(&settings, SIZE.key);
    assert_eq!((shown.source, shown.at_next_start), (Source::Stored, None));
    assert_eq!(
        set(&settings, &store, SIZE.key, "10").await.expect("set"),
        Outcome::Unchanged {
            value: Value::Integer(10),
            at_next_start: false,
        }
    );

    set(&settings, &store, SIZE.key, "30").await.expect("set");
    stop(store, settings).await;
    let (store, settings, handles) = site.start().await;
    assert_eq!(handles.size.get(), 30);
    let shown = state(&settings, SIZE.key);
    assert_eq!((shown.source, shown.at_next_start), (Source::Stored, None));

    // Stored, to the default, and still so once another value waits.
    set(&settings, &store, SIZE.key, "10").await.expect("set");
    stop(store, settings).await;
    let (store, settings, _handles) = site.start().await;
    assert_eq!(state(&settings, SIZE.key).source, Source::Stored);
    set(&settings, &store, SIZE.key, "40").await.expect("set");
    let shown = state(&settings, SIZE.key);
    assert_eq!(shown.value, Value::Integer(SIZE.default));
    assert_eq!(shown.source, Source::Stored);
    assert_eq!(shown.at_next_start, Some(Value::Integer(40)));
    stop(store, settings).await;
}

#[tokio::test]
async fn the_stored_value_again_changes_nothing() {
    let site = Site::new("unchanged");
    let (store, settings, _handles) = site.start().await;
    // The default is not stored: storing it is a change, which keeps the
    // value when a later build has another default.
    let outcome = set(&settings, &store, WAIT.key, "1500ms")
        .await
        .expect("set");
    assert!(matches!(outcome, Outcome::Changed { .. }));
    assert_eq!(state(&settings, WAIT.key).source, Source::Stored);
    let before = log_length(&store).await;
    let changes = settings.changes();
    let outcome = set(&settings, &store, WAIT.key, "1500ms")
        .await
        .expect("set");
    assert_eq!(
        outcome,
        Outcome::Unchanged {
            value: Value::Duration(WAIT.default),
            at_next_start: false,
        }
    );
    assert!(!changes.has_changed().expect("open"));
    assert_eq!(log_length(&store).await, before);
    stop(store, settings).await;
}

#[tokio::test]
async fn a_value_equal_to_a_bound_is_set() {
    let site = Site::new("bounds");
    let (store, settings, handles) = site.start().await;
    for bound in [WAIT.bounds.min, WAIT.bounds.max] {
        let text = Value::Duration(bound).to_string();
        set(&settings, &store, WAIT.key, &text).await.expect(&text);
        assert_eq!(handles.wait.get(), bound);
    }
    for bound in [SIZE.bounds.min, SIZE.bounds.max] {
        let text = bound.to_string();
        set(&settings, &store, SIZE.key, &text).await.expect(&text);
        let shown = state(&settings, SIZE.key);
        assert_eq!(shown.at_next_start, Some(Value::Integer(bound)));
    }
    let longest = "x".repeat(NAME.bounds.max_bytes);
    set(&settings, &store, NAME.key, &longest)
        .await
        .expect("the longest");
    assert_eq!(handles.name.get(), longest);
    stop(store, settings).await;
}

#[tokio::test]
async fn an_unknown_key_and_a_refused_value_commit_nothing() {
    let site = Site::new("refused");
    let (store, settings, handles) = site.start().await;
    let before = log_length(&store).await;
    for (key, text, named) in [
        ("nope", "1", &["nope"][..]),
        (WAIT.key, "soon", &[WAIT.key, "soon", "duration"]),
        (WAIT.key, "45s", &[WAIT.key, "45s", "1s", "30s"]),
        (WAIT.key, "999ms", &[WAIT.key, "999ms", "1s", "30s"]),
        (SIZE.key, "many", &[SIZE.key, "many", "integer"]),
        (SIZE.key, "101", &[SIZE.key, "101", "100"]),
        (LAX.key, "maybe", &[LAX.key, "maybe", "boolean"]),
        (NAME.key, "thirteen byte", &[NAME.key, "12 bytes"]),
        (NAME.key, "two\nlines", &[NAME.key, "text"]),
    ] {
        let refused = set(&settings, &store, key, text)
            .await
            .expect_err("refused")
            .to_string();
        for part in named {
            assert!(refused.contains(part), "{part}: {refused}");
        }
    }
    assert_eq!(log_length(&store).await, before);
    assert_eq!(handles.wait.get(), WAIT.default);
    assert_eq!(handles.name.get(), NAME.default);
    stop(store, settings).await;
}

#[tokio::test]
async fn a_change_that_may_weaken_security_is_marked() {
    let site = Site::new("weakens");
    let (store, settings, handles) = site.start().await;
    set(&settings, &store, LAX.key, "true").await.expect("set");
    set(&settings, &store, NAME.key, "Other")
        .await
        .expect("set");
    assert!(handles.lax.get());
    assert_eq!(handles.name.get(), "Other");
    assert_eq!(
        audited(&store).await,
        [
            entry(LAX.key, None, "true", true),
            entry(NAME.key, None, "Other", false),
        ]
    );
    assert!(state(&settings, LAX.key).weakens_security);
    assert!(!state(&settings, NAME.key).weakens_security);
    assert!(state(&settings, NAME.key).public);
    stop(store, settings).await;
}

/// The Operator reads the value back; the audit log and the messages about
/// it, which the log of the service may hold, never do.
#[tokio::test]
async fn a_value_about_a_person_is_in_no_entry_and_no_message() {
    let site = Site::new("personal");
    let (store, settings, handles) = site.start().await;
    for text in ["one@example.org", "two@example.org"] {
        set(&settings, &store, CONTACT.key, text)
            .await
            .expect("set");
        assert_eq!(handles.contact.get(), text);
        assert_eq!(
            state(&settings, CONTACT.key).value,
            Value::Text(text.to_owned())
        );
    }
    assert!(state(&settings, CONTACT.key).personal);
    let entries: Vec<(Option<String>, Option<String>)> = store
        .read(GLOBAL, |connection| {
            connection
                .prepare("SELECT old_value, new_value FROM audit_entries WHERE target = ?1")?
                .query_map([CONTACT.key], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect()
        })
        .await
        .expect("read");
    assert_eq!(entries, [(None, None), (None, None)]);

    for text in ["person.example.org", "a person\nand another"] {
        let refused = set(&settings, &store, CONTACT.key, text)
            .await
            .expect_err("refused")
            .to_string();
        assert!(refused.contains(CONTACT.key), "{refused}");
        assert!(!refused.contains("person"), "{refused}");
    }
    store
        .tamper(
            GLOBAL,
            "UPDATE settings SET value = 'a person' WHERE key = 'test.contact'",
        )
        .await
        .expect("written");
    let (registry, _handles) = registry();
    let (again, ignored) = Settings::load(registry, &store).await.expect("loaded");
    assert_eq!(ignored.len(), 1);
    let told = format!("{} {:?}", ignored[0], ignored[0]);
    assert!(!told.contains("person"), "{told}");
    again.finish().await;
    stop(store, settings).await;
}

#[tokio::test]
async fn a_commit_that_fails_changes_nothing() {
    let site = Site::new("failed");
    let (store, settings, handles) = site.start().await;
    store.stop_writer(GLOBAL, "a test").expect("stopped");
    let failed = set(&settings, &store, WAIT.key, "3s")
        .await
        .expect_err("failed");
    assert!(matches!(
        failed,
        SetError::Store(StoreError::WriterStopped { .. })
    ));
    assert_eq!(handles.wait.get(), WAIT.default);
    assert_eq!(state(&settings, WAIT.key).source, Source::Default);
    assert_eq!(audited(&store).await, []);
}

/// The audit entry and the setting are one batch: without the one, not the
/// other.
#[tokio::test]
async fn a_change_the_audit_log_refuses_is_not_stored() {
    let site = Site::new("unaudited");
    let (store, settings, handles) = site.start().await;
    set(&settings, &store, WAIT.key, "2s").await.expect("set");
    store
        .tamper(GLOBAL, "DELETE FROM audit_end")
        .await
        .expect("tampered");
    let before = log_length(&store).await;
    let refused = set(&settings, &store, WAIT.key, "3s")
        .await
        .expect_err("refused");
    assert!(refused.to_string().contains("audit"), "{refused}");
    assert_eq!(handles.wait.get(), Duration::from_secs(2));
    assert_eq!(log_length(&store).await, before);
    let stored: String = store
        .read(GLOBAL, |connection| {
            connection.query_row("SELECT value FROM settings", [], |row| row.get(0))
        })
        .await
        .expect("read");
    assert_eq!(stored, "2s");
    stop(store, settings).await;
}

#[tokio::test]
async fn a_stored_value_this_build_refuses_leaves_the_default_in_use() {
    let site = Site::new("stored-refused");
    let (store, settings, _handles) = site.start().await;
    set(&settings, &store, WAIT.key, "20s").await.expect("set");
    set(&settings, &store, SIZE.key, "50").await.expect("set");
    set(&settings, &store, LAX.key, "true").await.expect("set");
    stop(store, settings).await;

    // A build with narrower bounds, another type, and one setting less.
    let store = site.open().await;
    let mut builder = SettingsBuilder::default();
    let wait = builder.register(Setting {
        bounds: Range {
            max: Duration::from_secs(10),
            ..WAIT.bounds
        },
        ..WAIT
    });
    let size = builder.register(Setting::<Duration> {
        key: SIZE.key,
        ..WAIT
    });
    let registry = builder.build().expect("valid");
    let (settings, ignored) = Settings::load(registry, &store).await.expect("loaded");
    assert_eq!(wait.get(), WAIT.default);
    assert_eq!(size.get(), WAIT.default);
    let out_of_bounds = Refusal::OutOfBounds {
        text: Some("20s".to_owned()),
        bounds: "from 1s to 10s".to_owned(),
    };
    let other_kind = Refusal::StoredKind {
        stored: Some(Kind::Integer),
        kind: Kind::Duration,
    };
    assert_eq!(
        ignored,
        [
            Ignored::UnknownKey {
                key: LAX.key.to_owned()
            },
            Ignored::Refused {
                key: SIZE.key,
                refusal: other_kind.clone()
            },
            Ignored::Refused {
                key: WAIT.key,
                refusal: out_of_bounds.clone()
            },
        ]
    );
    let shown = state(&settings, WAIT.key);
    assert_eq!(shown.value, Value::Duration(WAIT.default));
    assert_eq!(shown.source, Source::DefaultForRefused(out_of_bounds));
    assert_eq!(
        state(&settings, SIZE.key).source,
        Source::DefaultForRefused(other_kind)
    );

    // Setting it again repairs it. The caller hears of the value that was in
    // use, the audit log of the one overwritten.
    let outcome = set(&settings, &store, WAIT.key, "5s").await.expect("set");
    let Outcome::Changed { old, .. } = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(old, Value::Duration(WAIT.default));
    assert_eq!(state(&settings, WAIT.key).source, Source::Stored);
    let changes = audited(&store).await;
    assert_eq!(
        changes.last(),
        Some(&entry(WAIT.key, Some("20s"), "5s", false))
    );
    stop(store, settings).await;

    // What the other build ignored was kept.
    let (store, settings, handles) = site.start().await;
    assert!(handles.lax.get());
    assert_eq!(handles.size.get(), 50);
    assert_eq!(handles.wait.get(), Duration::from_secs(5));
    stop(store, settings).await;
}

#[tokio::test]
async fn a_stored_kind_no_build_had_is_refused() {
    let site = Site::new("kind");
    let store = site.open().await;
    store
        .tamper(
            GLOBAL,
            "INSERT INTO settings VALUES ('test.wait', 300, '3s')",
        )
        .await
        .expect("written");
    let (registry, handles) = registry();
    let (settings, ignored) = Settings::load(registry, &store).await.expect("loaded");
    assert_eq!(handles.wait.get(), WAIT.default);
    assert_eq!(ignored.len(), 1);
    assert!(ignored[0].to_string().contains("unknown"), "{}", ignored[0]);
    stop(store, settings).await;
}

/// A damaged row is one more row this build refuses.
#[tokio::test]
async fn a_stored_text_that_is_not_utf8_is_ignored() {
    let site = Site::new("utf8");
    let store = site.open().await;
    store
        .tamper(
            GLOBAL,
            "INSERT INTO settings VALUES (CAST(x'ff61' AS TEXT), 1, 'true');
             INSERT INTO settings VALUES ('test.name', 4, CAST(x'6162ff' AS TEXT));
             INSERT INTO settings VALUES ('test.size', 2, '20')",
        )
        .await
        .expect("written");
    let (registry, handles) = registry();
    let (settings, ignored) = Settings::load(registry, &store).await.expect("loaded");
    assert_eq!(
        ignored,
        [
            Ignored::Refused {
                key: NAME.key,
                refusal: Refusal::NotUtf8
            },
            Ignored::UnknownKey {
                key: "\u{fffd}a".to_owned()
            },
        ]
    );
    assert_eq!(handles.name.get(), NAME.default);
    assert_eq!(handles.size.get(), 20, "the other rows are read");
    assert_eq!(
        state(&settings, NAME.key).source,
        Source::DefaultForRefused(Refusal::NotUtf8)
    );
    set(&settings, &store, NAME.key, "Other")
        .await
        .expect("set");
    assert_eq!(
        audited(&store).await,
        [entry(NAME.key, Some("ab\u{fffd}"), "Other", false)]
    );
    stop(store, settings).await;
}

#[tokio::test]
async fn the_overwritten_text_is_cut_on_a_character_boundary() {
    let site = Site::new("cut");
    let store = site.open().await;
    let kept = "x".repeat(SETTING_TEXT_MAX_BYTES - 1);
    store
        .tamper(
            GLOBAL,
            format!("INSERT INTO settings VALUES ('test.name', 4, '{kept}\u{e9}y')"),
        )
        .await
        .expect("written");
    let (registry, _handles) = registry();
    let (settings, _) = Settings::load(registry, &store).await.expect("loaded");
    set(&settings, &store, NAME.key, "Other")
        .await
        .expect("set");
    assert_eq!(
        audited(&store).await,
        [entry(NAME.key, Some(&kept), "Other", false)]
    );
    stop(store, settings).await;
}

/// The value of a setting without restart is never seen waiting, which it
/// would be between its handle and what is known of its row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_during_changes_shows_the_value_with_its_row() {
    let site = Site::new("list");
    let (store, settings, _handles) = site.start().await;
    set(&settings, &store, WAIT.key, "2s").await.expect("set");
    let settings = Arc::new(settings);
    let done = Arc::new(AtomicBool::new(false));
    let listing = std::thread::spawn({
        let (settings, done) = (Arc::clone(&settings), Arc::clone(&done));
        move || {
            while !done.load(Ordering::Relaxed) {
                let shown = state(&settings, WAIT.key);
                assert_eq!((shown.source, shown.at_next_start), (Source::Stored, None));
            }
        }
    });
    for round in 0..200 {
        let text = if round % 2 == 0 { "3s" } else { "2s" };
        set(&settings, &store, WAIT.key, text).await.expect("set");
    }
    done.store(true, Ordering::Relaxed);
    listing.join().expect("never seen waiting");
    let settings = Arc::into_inner(settings).expect("the last holder");
    stop(store, settings).await;
}

/// Many changes of one setting at once: the log has them in the order they
/// were committed, each with the value the one before left, and the handle
/// holds the last.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changes_at_once_are_audited_in_order_and_the_last_is_in_use() {
    let site = Site::new("at-once");
    let (store, settings, handles) = site.start().await;
    let settings = Arc::new(settings);
    let mut changing = tokio::task::JoinSet::new();
    for seconds in 2..=20 {
        let (settings, store) = (Arc::clone(&settings), Arc::clone(&store));
        changing.spawn(async move {
            set(&settings, &store, WAIT.key, &format!("{seconds}s"))
                .await
                .expect("set");
        });
    }
    let asked = changing.len();
    while let Some(done) = changing.join_next().await {
        done.expect("ran");
    }
    let changes = audited(&store).await;
    assert_eq!(changes.len(), asked);
    let mut before = None;
    for (_, old, new, _) in changes {
        assert_eq!(old, before);
        before = Some(new);
    }
    let in_use = Value::Duration(handles.wait.get()).to_string();
    assert_eq!(Some(in_use), before);
    let settings = Arc::into_inner(settings).expect("the last holder");
    stop(store, settings).await;
}

/// The caller goes away while the writer holds the commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_whose_caller_left_is_still_put_in_use() {
    const POINT: PausePoint = PausePoint::WriterCommit;
    let site = Site::new("caller-left");
    let (store, settings, handles) = site.start().await;
    store.arm_pause(POINT).expect("armed");
    {
        let mut change = std::pin::pin!(set(&settings, &store, WAIT.key, "3s"));
        while !store.wait_paused(POINT, Duration::ZERO).expect("open") {
            let early = tokio::time::timeout(Duration::from_millis(1), change.as_mut()).await;
            assert!(early.is_err(), "answered before the commit");
        }
    }
    assert_eq!(handles.wait.get(), WAIT.default);
    store.release_pause(POINT).expect("released");
    settings.finish().await;
    assert_eq!(handles.wait.get(), Duration::from_secs(3));
    assert_eq!(audited(&store).await, [entry(WAIT.key, None, "3s", false)]);
    stop(store, settings).await;
}

/// Resets `key` with a batch that has nothing else, and says how many ops it had.
async fn reset(settings: &Settings, store: &Arc<Store>, key: &str) -> Result<usize, SetError> {
    let store = Arc::clone(store);
    let resetting =
        settings.reset_within(peer(), Origin::Administrator, AT, key, async move |batch| {
            let length = batch.len();
            if length > 0 {
                store.submit(GLOBAL, batch).await?;
            }
            Ok(length)
        });
    resetting.await
}

/// The default goes in with what somebody else commits, or neither does.
#[tokio::test]
async fn a_setting_is_reset_with_what_somebody_else_commits() {
    let site = Site::new("reset");
    let (store, settings, handles) = site.start().await;
    set(&settings, &store, WAIT.key, "3s").await.expect("set");
    let set_to = entry(WAIT.key, None, "3s", false);

    let failed = settings.reset_within(peer(), Origin::Administrator, AT, WAIT.key, async |_| {
        Err::<(), _>(StoreError::Closed)
    });
    let failed = failed.await.expect_err("refused");
    assert!(matches!(failed, SetError::Store(StoreError::Closed)));
    assert_eq!(handles.wait.get(), Duration::from_secs(3));
    assert_eq!(audited(&store).await, std::slice::from_ref(&set_to));

    // Two ops the first time, and none once the default is stored.
    let unknown = reset(&settings, &store, "test.nothing").await;
    assert!(matches!(unknown, Err(SetError::UnknownKey { .. })));
    assert_eq!(reset(&settings, &store, WAIT.key).await.expect("reset"), 2);
    assert_eq!(handles.wait.get(), WAIT.default);
    let back = entry(WAIT.key, Some("3s"), "1500ms", false);
    assert_eq!(audited(&store).await, [set_to, back]);
    assert_eq!(
        reset(&settings, &store, WAIT.key).await.expect("nothing"),
        0
    );
    assert_eq!(audited(&store).await.len(), 2);
    stop(store, settings).await;
}

#[tokio::test]
async fn no_change_goes_in_while_somebody_reads() {
    let site = Site::new("turn");
    let (store, settings, handles) = site.start().await;
    {
        let mut change = std::pin::pin!(set(&settings, &store, WAIT.key, "3s"));
        let read = settings.while_none_changes(async {
            let early = tokio::time::timeout(Duration::from_millis(50), change.as_mut()).await;
            assert!(early.is_err(), "it has to wait");
            handles.wait.get()
        });
        assert_eq!(read.await, WAIT.default);
        change.await.expect("set");
    }
    assert_eq!(handles.wait.get(), Duration::from_secs(3));
    stop(store, settings).await;
}
