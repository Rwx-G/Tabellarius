//! The keys of the reputation services: in use where a name is asked, and
//! nowhere to be read.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU8, Ordering};

use tabellarius_config::Secret;
use tabellarius_dns::{BlocklistAnswer, Dns, Question, TestResult, TrustAnchor, Unusable};
use tabellarius_types::egress::reputation::{
    Allowed, Asked, Expected, InstallType, KeyedZone, Provider, Service, Switch,
};
use tabellarius_types::limits::REPLACED_SECRET_HIDDEN_FOR;

use super::*;
use crate::logging::Scrubber;
use crate::secrets;
use crate::test_nameserver::{Nameserver, Reply};

const KEY: &str = "Zq7testkey0123456789";
const PROVIDER: Provider = Provider::Spamhaus;

/// The site where a store opens in this process, with its settings in use.
async fn with_key(site: &Site) -> (Arc<Store>, Arc<Settings>, Sections) {
    let store = open_store(site, Registries::assemble(), Arc::new(SystemClock)).await;
    let store = Arc::new(store);
    let mut sections = settings::assemble().expect("settings");
    let registry = std::mem::replace(
        &mut sections.registry,
        settings::assemble().expect("settings").registry,
    );
    let (settings, _) = Settings::load(registry, &store).await.expect("loaded");
    set(&settings, &store, PROVIDER, KEY).await;
    (store, Arc::new(settings), sections)
}

/// The scrubber a server with these settings has.
fn scrubber_of(sections: &Sections) -> Scrubber {
    let pseudonyms = Pseudonyms::new(Arc::new(SystemClock));
    Scrubber::of_server(Arc::new(pseudonyms), &sections.reputation)
}

async fn set(settings: &Settings, store: &Arc<Store>, provider: Provider, key: &str) {
    let actor = Actor::new(Principal::System);
    let secret = Secret::new(key.to_owned());
    let set = settings.set_secret(store, actor, 0, provider.secret(), secret);
    set.await.expect("set");
}

async fn close(store: Arc<Store>, settings: Arc<Settings>) {
    settings.finish().await;
    let store = Arc::into_inner(store).expect("the last holder");
    store.close().await.expect("closed");
}

/// What the nameserver of [`answering`] says of every address.
const LISTED: u8 = 0;
const REFUSED: u8 = 1;
const FAILED: u8 = 2;
const SILENT: u8 = 3;

/// A nameserver that answers every name as it is told.
fn answering(address: &'static str) -> (Nameserver, Arc<AtomicU8>) {
    let how = Arc::new(AtomicU8::new(LISTED));
    let told = Arc::clone(&how);
    let nameserver = Nameserver::on(address, move |_| match told.load(Ordering::SeqCst) {
        LISTED => Reply::Addresses(vec![Ipv4Addr::new(127, 0, 0, 2)]),
        REFUSED => Reply::Addresses(vec![Ipv4Addr::new(127, 255, 255, 254)]),
        FAILED => Reply::Failure,
        _ => Reply::Silence,
    });
    (nameserver, how)
}

/// Keeps every alert raised, in all the forms it has.
#[derive(Default)]
struct Raised(Mutex<Vec<String>>);

impl AlertSink for Raised {
    fn raise(&self, alert: Alert) {
        let text = format!("{alert} {alert:?} {:?}", alert.key());
        self.0.lock().expect("held").push(text);
    }

    fn clear(&self, _: &AlertKey) {}
}

fn assert_without_key(what: &str, text: &str) {
    let key = KEY.to_ascii_lowercase();
    assert!(!text.to_ascii_lowercase().contains(&key), "{what}: {text}");
}

/// The key is part of the name a list is asked, so it reaches the resolver.
/// At the level that says the most, no line has it.
#[test]
fn the_key_in_the_name_asked_reaches_no_log_no_alert_and_no_answer() {
    const NAMESERVER: &str = "127.0.53.4";
    let (nameserver, answers) = answering(NAMESERVER);
    let site = Site::new();
    let resolv_conf = site.config().with_file_name("resolv.conf");
    nameserver.name_in(&resolv_conf);
    // A zone nobody has, so a mistake here asks nobody.
    let zen = Service::named("spamhaus-zen").expect("in the catalog");
    let service = Service {
        keyed_zone: Some(KeyedZone {
            provider: PROVIDER,
            after_key: "list.invalid-zone.test",
        }),
        ..*zen
    };

    current_thread().block_on(async {
        let (store, settings, sections) = with_key(&site).await;
        let handle = &sections.reputation.keys()[0];
        let captured = Captured::default();
        let output = captured.clone();
        let hides = scrubber_of(&sections);
        let subscriber = logging::subscriber(LogLevel::Trace, hides.clone(), false, move || {
            output.clone()
        });
        let _guard = tracing::subscriber::set_default(subscriber);

        let alerts = Arc::new(Raised::default());
        let dns = Dns::new(tabellarius_dns::Settings {
            resolv_conf,
            trust_anchor: TrustAnchor::root(),
            alerts: Arc::clone(&alerts) as Arc<dyn AlertSink>,
            clock: Arc::new(SystemClock),
            cache_usage: Box::new(|_| ()),
        });
        dns.check().await;
        let key = handle.get().expect("set");
        assert_eq!(key.expose(), KEY);
        let mut told = Vec::new();
        for (last, how) in [LISTED, REFUSED, FAILED, SILENT].into_iter().enumerate() {
            answers.store(how, Ordering::SeqCst);
            let address = Ipv4Addr::new(192, 0, 2, u8::try_from(last).expect("small"));
            let question = Question::Address(address.into());
            let answer = dns.reputation(&service, Some(key.expose()), question).await;
            let answer = answer.expect("asked");
            match how {
                LISTED => assert!(matches!(answer, BlocklistAnswer::Listed(_)), "{answer:?}"),
                REFUSED => assert!(
                    matches!(answer, BlocklistAnswer::Unavailable(Unusable::Refused(..))),
                    "{answer:?}"
                ),
                _ => assert_eq!(answer, BlocklistAnswer::Unavailable(Unusable::NoAnswer)),
            }
            told.push(format!("{answer:?}"));
        }
        let tested = dns
            .test_reputation(&service, Some(key.expose()), Asked::Ipv4)
            .await
            .expect("asked");
        assert_eq!(tested, TestResult::NoAnswer);
        told.push(format!("{tested} {tested:?}"));

        let lowered = KEY.to_ascii_lowercase();
        let asked = nameserver.asked();
        assert!(
            asked.iter().any(|name| name.contains(&lowered)),
            "{asked:?}"
        );
        let log = captured.text();
        assert!(
            log.contains("secret-withheld"),
            "the resolver names it: {log}"
        );
        assert_without_key("the log", &log);
        for answer in told {
            assert_without_key("an answer", &answer);
        }
        let raised = alerts.0.lock().expect("held").join("\n");
        assert!(raised.contains(service.name()), "{raised}");
        assert_without_key("an alert", &raised);

        // The texts nobody chose: an error, a panic, another case.
        let name = format!("2.0.0.127.{}.list", KEY.to_ascii_uppercase());
        for text in [
            format!("no record of {name}"),
            format!("panicked at {name}"),
        ] {
            assert_without_key("a text", &hides.text(&text));
        }
        // Replaced, it may still be in a lookup under way.
        let actor = Actor::new(Principal::System);
        let removed = settings.remove_secret(&store, actor, 0, PROVIDER.secret());
        assert!(removed.await.expect("removed"));
        assert_without_key("a text", &hides.text(&name));
        close(store, settings).await;
    });
}

/// A key that was pasted cut short is replaced by the whole one, and either may
/// be in a line: none leaves the end of the other.
#[test]
fn a_key_that_begins_or_holds_another_leaves_nothing_of_itself() {
    let site = Site::new();
    current_thread().block_on(async {
        let (store, settings, sections) = with_key(&site).await;
        let hides = scrubber_of(&sections);
        let whole = "Zq7testkey0123456789andTHEremainder";
        let around = format!("before{whole}after");
        assert!(whole.starts_with(KEY));
        for (provider, key) in [
            (PROVIDER, whole),
            (Provider::Abusix, &around),
            (Provider::Uribl, KEY),
        ] {
            set(&settings, &store, provider, key).await;
        }
        for asked in [KEY, whole, &around] {
            let text = hides.text(&format!("query 2.0.0.127.{asked}.list.test. A"));
            assert_eq!(text, "query 2.0.0.127.secret-withheld.list.test. A");
            let twice = hides.text(&format!("{asked}.{asked}"));
            assert_eq!(twice, "secret-withheld.secret-withheld");
        }
        close(store, settings).await;
    });
}

/// The ids and the addresses are known by the words around them, which no key
/// may change.
#[test]
fn a_key_changes_nothing_of_how_an_id_or_an_address_is_hidden() {
    let site = Site::new();
    current_thread().block_on(async {
        let (store, settings, sections) = with_key(&site).await;
        let hides = scrubber_of(&sections);
        let id = NonZeroU64::new(0x3f3f_3f3f_3f3f_3f3f).expect("not zero");
        let id = AccountId::from_allocated(id).to_string();
        // The word before the id ends as a key does, and ends one too.
        let key = "quotaofthisaccount";
        set(&settings, &store, Provider::Uribl, key).await;
        for text in [
            format!("{key} {id} is full"),
            format!("{key}.account {id} is full"),
            format!("{key}@example.com and account {id}"),
            format!("user01@{key}.example.com and account {id}"),
        ] {
            let hidden = hides.text(&text);
            for gone in [key, &id, "user01", "example.com"] {
                assert!(!hidden.contains(gone), "{text} -> {hidden}");
            }
            assert!(hidden.contains("account-withheld"), "{hidden}");
        }
        close(store, settings).await;
    });
}

#[test]
fn a_key_opens_the_services_of_its_provider_alone() {
    let site = Site::new();
    current_thread().block_on(async {
        let (store, settings, sections) = with_key(&site).await;
        let actor = Actor::new(Principal::System);
        let organization = InstallType::Organization;
        let typed = settings.set(
            &store,
            actor,
            0,
            "server.install_type",
            organization.as_str(),
        );
        typed.await.expect("set");
        for provider in Provider::ALL {
            let services = sections.reputation.services_of(provider);
            assert!(!services.is_empty(), "{provider}");
            for (service, standing) in services {
                let expected = service.standing(organization, Switch::Auto, provider == PROVIDER);
                assert_eq!(standing, expected, "{}", service.name());
            }
        }
        close(store, settings).await;
    });
}

/// A key that does not open is an error in the log of the server, which starts
/// all the same; and its job takes it away once another DEK is the newest.
#[test]
fn a_damaged_key_is_an_error_at_the_start_and_the_server_removes_it() {
    let site = Site::new();
    current_thread().block_on(async {
        let (store, settings, _) = with_key(&site).await;
        let damage = "UPDATE secrets SET sealed = x'00'".to_owned();
        store
            .tamper(DatabaseName::Global, damage)
            .await
            .expect("tampered");
        store.rotate_server_dek().await.expect("rotated");
        close(store, settings).await;
    });
    site.hand_over();
    let mut server = site.serve();
    server.wait_ready();
    let error_with = |server: &harness::Server, text: &str| {
        let log = server.log();
        log.lines().any(|line| {
            line.contains("ERROR") && line.contains(PROVIDER.secret()) && line.contains(text)
        })
    };
    // The log comes by another way than the word that the server is ready.
    wait_until("the error of the start", || {
        error_with(&server, "does not open")
    });
    wait_until("the damaged key is removed", || {
        error_with(&server, "was removed: set it again")
    });
    let none = site.administer(&["reputation", "key", "remove", PROVIDER.as_str()]);
    assert!(none.starts_with("there was no key"), "{none}");
    server.stop();
}

/// The job of the server seals them again without a wait for a restart.
#[test]
fn the_keys_are_sealed_again_after_a_rotation() {
    let site = Site::new();
    current_thread().block_on(async {
        let (store, settings, _) = with_key(&site).await;
        store.rotate_server_dek().await.expect("rotated");
        let newest = store.newest_server_dek_generation().expect("one").get();
        let work = secrets::keep_sealed(
            Arc::clone(&settings),
            Arc::clone(&store),
            Arc::new(SystemClock),
            Duration::from_millis(5),
        );
        let sealed = async {
            loop {
                let under: Vec<u32> = store
                    .read(DatabaseName::Global, |reader| {
                        reader
                            .prepare("SELECT key_generation FROM secrets")?
                            .query_map([], |row| row.get(0))?
                            .collect()
                    })
                    .await
                    .expect("read");
                if under == [newest] {
                    break;
                }
                sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            () = work => unreachable!("it never ends"),
            sealed = timeout(Duration::from_secs(30), sealed) => sealed.expect("sealed again"),
        }
        close(store, settings).await;
    });
}

/// A key replaced long ago is let go of by the same job.
#[test]
fn a_replaced_key_is_forgotten_once_nothing_can_write_it() {
    let site = Site::new();
    current_thread().block_on(async {
        let (store, settings, sections) = with_key(&site).await;
        set(&settings, &store, PROVIDER, "anothertestkey0123").await;
        let hides = scrubber_of(&sections);
        let clock = Arc::new(ManualClock::new(0));
        let work = secrets::keep_sealed(
            Arc::clone(&settings),
            Arc::clone(&store),
            Arc::clone(&clock) as Arc<dyn Clock>,
            Duration::from_millis(5),
        );
        let forgotten = async {
            // Rounds of the job, of which each one sees the time there is.
            sleep(Duration::from_millis(200)).await;
            assert_without_key("a text", &hides.text(KEY));
            clock.elapse(REPLACED_SECRET_HIDDEN_FOR);
            while hides.text(KEY) != KEY {
                sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            () = work => unreachable!("it never ends"),
            forgotten = timeout(Duration::from_secs(30), forgotten) => forgotten.expect("forgotten"),
        }
        assert!(!hides.text("anothertestkey0123").contains("another"));
        close(store, settings).await;
    });
}

fn set_key(site: &Site, input: &str) -> std::process::Output {
    let mut setting = site
        .command(harness::server_binary(), SERVICE_UID)
        .args(["admin", "reputation", "key", "set", PROVIDER.as_str()])
        .args(["--reason", "a contract"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("started");
    let mut stdin = setting.stdin.take().expect("piped");
    stdin.write_all(input.as_bytes()).expect("written");
    drop(stdin);
    setting.wait_with_output().expect("ended")
}

#[test]
fn a_key_is_set_from_the_standard_input_and_shown_nowhere() {
    let site = Site::new();
    site.configure("log_level = \"trace\"\n");
    let mut server = site.serve();
    server.wait_ready();
    let mut shown = String::new();
    let mut set = |input: &str, succeeds: bool| {
        let output = set_key(&site, input);
        assert_eq!(output.status.success(), succeeds, "{output:?}");
        let text = |bytes| String::from_utf8(bytes).expect("text");
        let told = format!("{}{}", text(output.stdout), text(output.stderr));
        shown.push_str(&told);
        told
    };
    let line = |service: &str, standing: &str| {
        let service = Service::named(service).expect("in the catalog");
        format!("  {}: {standing} ({})\n", service.name(), service.setting)
    };

    let refused = set(&format!("{KEY} {KEY}\n"), false);
    assert!(refused.contains(&Provider::describe_key()), "{refused}");
    let short = set(&KEY[..Provider::KEY_MIN_CHARS - 1], false);
    assert!(short.contains(&Provider::describe_key()), "{short}");
    let nothing = set("", false);
    assert!(nothing.contains("no key was set"), "{nothing}");
    // The default Install type is Personal, so ZEN was on without a key.
    let first = set(&format!("{KEY}\n"), true);
    assert!(first.starts_with("the key of spamhaus is set\n"), "{first}");
    assert!(first.contains(&line("spamhaus-zen", "on")), "{first}");
    // A paid contract is something the server cannot see.
    assert!(first.contains(&line("spamhaus-hbl", "off")), "{first}");
    let again = set(&format!("{KEY}\n"), true);
    assert!(
        again.starts_with("the key of spamhaus is replaced\n"),
        "{again}"
    );

    // An argument would be read by every user of the host.
    let argument = site.admin(SERVICE_UID, &["reputation", "key", "set", "spamhaus", KEY]);
    assert!(!argument.status.success());
    shown.push_str(&site.administer(&["config", "list"]));
    shown.push_str(&site.administer(&["alerts", "list"]));
    assert!(site.administer(VERIFY).contains("intact: 2 entries"));
    let log = server.stop();
    assert_without_key("what the commands say", &shown);
    assert_without_key("the log", &log);
    let database = decrypted(&site, DatabaseName::Global);
    assert_without_key("the database", &String::from_utf8_lossy(&database));

    // It is there after a restart, and goes.
    let mut server = site.serve();
    server.wait_ready();
    let remove = ["reputation", "key", "remove", PROVIDER.as_str()];
    let removed = site.administer(&remove);
    assert!(
        removed.starts_with("the key of spamhaus is removed\n"),
        "{removed}"
    );
    let none = site.administer(&remove);
    assert!(none.starts_with("there was no key of spamhaus\n"), "{none}");
    assert!(site.administer(VERIFY).contains("intact: 3 entries"));
    server.stop();
}

/// The nameserver of a server whose lists work with [`KEY`] and in the public
/// zones alike, but for the two that are told apart by the tests below.
fn working(address: &'static str) -> Nameserver {
    Nameserver::on(address, |name| {
        let is_of = |service: &&Service| {
            let public = service.public_zone.map(str::to_owned);
            let keyed = service.zone(Some(&KEY.to_ascii_lowercase()));
            let mut zones = public.into_iter().chain(keyed);
            zones.any(|zone| name.ends_with(&format!(".{zone}")))
        };
        let Some(service) = Service::CATALOG.iter().find(is_of) else {
            return Reply::NoName;
        };
        if service.name() == REFUSING {
            return Reply::Addresses(vec![Ipv4Addr::new(127, 255, 255, 254)]);
        }
        let mut tests = service.asked.iter().map(|(_, test)| test);
        let listed = tests.find(|test| {
            let entry = test.listed.text.to_ascii_lowercase();
            name.starts_with(&format!("{entry}."))
        });
        match listed.map(|test| test.expected) {
            None => Reply::NoName,
            Some(Expected::Exactly(codes)) => Reply::Addresses(codes.to_vec()),
            Some(Expected::Bits(bits)) => Reply::Addresses(vec![Ipv4Addr::new(127, 0, 0, bits)]),
            Some(Expected::AnyListing) => Reply::Addresses(vec![service.codes.listings[0].address]),
        }
    })
}

/// The service that refuses the host of [`working`].
const REFUSING: &str = "spamhaus-dbl";

/// The part of `shown` about the service `name`.
fn about<'a>(shown: &'a str, name: &str) -> &'a str {
    let start = shown.find(&format!("{name}: ")).expect("listed");
    let rest = &shown[start..];
    let is_next = |(at, _): &(usize, &str)| !rest[at + 1..].starts_with(' ');
    let end = rest.match_indices('\n').find(is_next);
    &rest[..end.map_or(rest.len(), |(at, _)| at)]
}

/// What the commands show of the services the running server tests, and a
/// change, which it follows at once.
#[test]
fn the_server_tests_its_services_and_says_which_are_in_use() {
    let nameserver = working("127.0.53.6");
    let site = Site::new();
    nameserver.name_in(&site.config().with_file_name("resolv.conf"));
    let server = breakable_server(&site, None);
    let list = || site.administer(&["reputation", "list"]);
    wait_until("the first tests", || {
        !list().contains("until its first test")
    });
    let shown = list();
    for service in Service::CATALOG {
        let part = about(&shown, service.name());
        assert!(part.contains(service.setting), "{part}");
        if service.personal != Allowed::Free {
            assert!(part.contains(": off, its terms"), "{part}");
            continue;
        }
        for told in [
            service.egress.discloses,
            service.terms,
            service.terms_url,
            service.read_on,
        ] {
            assert!(part.contains(told), "{told}: {part}");
        }
        for (asked, _) in service.asked {
            let state = match service.name() == REFUSING {
                true => "NOT IN USE, its test failed: it refuses the resolver of this host",
                false => "in use",
            };
            assert!(part.contains(&format!("  {asked}: {state}")), "{part}");
        }
    }
    let alerts = || site.administer(&["alerts", "list"]);
    let open = |alerts: &str| {
        let lines: Vec<&str> = alerts.lines().collect();
        let of_tests = lines.windows(2).filter(|pair| {
            pair[0].starts_with("open") && pair[1].contains("the reputation service")
        });
        of_tests.map(|pair| pair[1].to_owned()).collect::<Vec<_>>()
    };
    wait_until("the alert", || open(&alerts()).len() == 1);
    assert!(open(&alerts())[0].contains(REFUSING), "{}", alerts());

    let refusing = Service::named(REFUSING).expect("in the catalog");
    let asked_before = nameserver.asked().len();
    site.administer(&["config", "set", refusing.setting, "off"]);
    wait_until("the alert is cleared", || open(&alerts()).is_empty());
    let tested = site.administer(&["reputation", "test", REFUSING]);
    assert_eq!(
        tested,
        format!(
            "{REFUSING}: off, it is switched off ({})\n",
            refusing.setting
        )
    );
    let zone = refusing.public_zone.expect("one");
    let asked = nameserver.asked();
    let since = asked[asked_before..].iter();
    assert_eq!(since.filter(|name| name.ends_with(zone)).count(), 0);
    let tested = site.administer(&["reputation", "test"]);
    assert_eq!(
        tested.matches(": in use\n").count(),
        shown.matches(": in use\n").count()
    );

    // Every service asked is one the terms allow.
    for service in Service::CATALOG {
        let Some(zone) = service.public_zone else {
            continue;
        };
        let was_asked = asked.iter().any(|name| name.ends_with(zone));
        assert_eq!(
            was_asked,
            service.personal == Allowed::Free,
            "{}",
            service.name()
        );
    }
    let unknown = site.admin(SERVICE_UID, &["reputation", "test", "nobody"]);
    assert!(!unknown.status.success());
    server.stop();
}

/// The key goes to the nameserver of the host, and nowhere else that can be
/// read: neither the log at the level that says the most, nor an alert, nor a
/// command, nor a file.
#[test]
fn a_key_in_use_by_the_running_server_is_shown_nowhere() {
    let nameserver = working("127.0.53.7");
    let site = Site::new();
    nameserver.name_in(&site.config().with_file_name("resolv.conf"));
    site.configure("log_level = \"trace\"\n");
    let server = breakable_server(&site, None);
    assert!(set_key(&site, KEY).status.success());
    let zen = Service::named("spamhaus-zen").expect("in the catalog");
    let keyed = zen.zone(Some(&KEY.to_ascii_lowercase())).expect("one");
    let mut shown = site.administer(&["reputation", "test"]);
    assert!(
        about(&shown, zen.name()).contains("IPv4: in use"),
        "{shown}"
    );
    let with_key = |names: Vec<String>| names.iter().any(|name| name.ends_with(&keyed));
    assert!(with_key(nameserver.asked()));
    wait_until("the alert", || {
        site.administer(&["alerts", "list"]).contains(REFUSING)
    });
    for command in [
        ["reputation", "list"],
        ["alerts", "list"],
        ["config", "list"],
    ] {
        shown.push_str(&site.administer(&command));
    }
    let log = server.stop();
    assert!(log.contains("secret-withheld"), "the resolver names it");
    assert_without_key("what the commands say", &shown);
    assert_without_key("the log", &log);
    let database = decrypted(&site, DatabaseName::Global);
    assert_without_key("the database", &String::from_utf8_lossy(&database));
    let files = site.data_files().into_iter();
    for file in files.filter(|path| path.is_file()) {
        let bytes = std::fs::read(&file).expect("read");
        assert_without_key("a file", &String::from_utf8_lossy(&bytes));
    }
}

/// The process tests start servers by the dozen, and none may reach a real
/// service.
#[test]
fn the_server_under_test_reads_no_nameserver_of_the_host() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    wait_until("the first check", || {
        let status = site.administer(&["dns", "status"]);
        status.contains(&format!("cannot read {}", harness::NO_RESOLV_CONF))
    });
    server.stop();
}
