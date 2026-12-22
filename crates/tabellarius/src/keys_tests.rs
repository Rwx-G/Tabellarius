//! `keys init` with a `systemd-creds` of the tests: a script that keeps what
//! it was run with, and goes wrong on demand. The real one runs in
//! `tests/e2e/run.sh host`. Run as root, as in the CI image.

use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use tabellarius_crypto::{CREDENTIAL_NAME, CredentialName, MasterKeys};
use tabellarius_store::SERVER_KEYS_FILE;
use tabellarius_types::{Clock, SystemClock};

use super::{
    Created, DEBUG_REGISTER, HOST_SECRET, KeysError, MACHINE_ID, Places, SYSTEMD_CREDS,
    SYSTEMD_VERSION_MIN, init,
};

/// Turns the digits of a key into other letters and back. `$KEPT` gets what
/// each run was given.
const TOOL: &str = r#"#!/bin/sh
KEPT=@KEPT@
printf '%s\n' "$*" >> "$KEPT/arguments"
env >> "$KEPT/environment"
echo "$(ulimit -S -c) $(ulimit -H -c)" >> "$KEPT/core-limits"
trial() { grep -q trial "$KEPT/input"; }
case $1 in
  --version) echo "systemd @VERSION@ (@VERSION@.1-1)"; echo '+PAM +TPM2' ;;
  encrypt) cat > "$KEPT/input"; trial || cp "$KEPT/input" "$KEPT/key"
    @ENCRYPT@
    tr '0-9a-f' 'G-V' < "$KEPT/input" ;;
  decrypt) cat > "$KEPT/input"
    @DECRYPT@
    tr 'G-V' '0-9a-f' < "$KEPT/input" ;;
esac
"#;

/// A host of the tests, removed on drop.
struct TestHost {
    root: PathBuf,
    places: Places,
}

impl Drop for TestHost {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl TestHost {
    fn new() -> Self {
        Self::with_tool("252", ":", ":")
    }

    /// A host whose tool runs `encrypt` and `decrypt` before it does its
    /// work.
    fn with_tool(version: &str, encrypt: &str, decrypt: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "tabellarius-keys-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        for directory in ["kept", "data", "etc"] {
            fs::create_dir_all(root.join(directory)).expect("created");
        }
        let host = Self {
            places: Places {
                systemd_creds: root.join("systemd-creds"),
                store: root.join("etc/credstore.encrypted"),
                other_stores: vec![root.join("etc/credstore"), root.join("run/credstore")],
                tpm2_device: root.join("tpmrm0"),
                tpm2_registers: root.join("tpm0"),
                // Of no file system that a restart empties, wherever the
                // tests run. Nothing is written there.
                host_secret: PathBuf::from("/usr/lib/credential.secret"),
                deadline: Duration::from_secs(20),
            },
            root,
        };
        let script = TOOL
            .replace("@KEPT@", &host.root.join("kept").display().to_string())
            .replace("@VERSION@", version)
            .replace("@ENCRYPT@", encrypt)
            .replace("@DECRYPT@", decrypt);
        let text = host.root.join("tool.txt");
        fs::write(&text, script).expect("written");
        // By another process: a program this one still has open for writing,
        // or a child it forks meanwhile, cannot be run.
        let installed = Command::new("install")
            .args(["-m", "755"])
            .args([&text, &host.places.systemd_creds])
            .status();
        assert!(installed.expect("runs").success());
        host.configure("");
        host
    }

    fn configure(&self, more: &str) {
        let text = format!(
            "data_directory = \"{}\"\nhost_name = \"mail.example.com\"\n{more}",
            self.root.join("data").display()
        );
        fs::write(self.config(), text).expect("written");
    }

    /// Gives the host a TPM2 with two banks, whose debug register holds
    /// `register` in the second.
    fn with_tpm2(self, register: &str) -> Self {
        fs::write(&self.places.tpm2_device, "").expect("written");
        for (bank, value) in [("pcr-sha1", ZERO), ("pcr-sha256", register)] {
            let bank = self.places.tpm2_registers.join(bank);
            fs::create_dir_all(&bank).expect("created");
            fs::write(bank.join(DEBUG_REGISTER), format!("{value}\n")).expect("written");
        }
        self
    }

    fn config(&self) -> PathBuf {
        self.root.join("tabellarius.toml")
    }

    fn init(&self) -> Result<Created, KeysError> {
        init(&self.config(), &self.places)
    }

    fn credential(&self) -> PathBuf {
        self.places.store.join(CREDENTIAL_NAME)
    }

    fn kept(&self, name: &str) -> String {
        fs::read_to_string(self.root.join("kept").join(name)).unwrap_or_default()
    }

    /// The digits of the key the tool was given.
    fn key(&self) -> String {
        let line = self.kept("key");
        let digits = line.trim_end().strip_prefix("1 ").expect("generation 1");
        assert_eq!(digits.len(), 64);
        digits.to_owned()
    }

    /// Fails when a file of the host but those the tool kept, or `said`,
    /// holds the key as its digits, its bytes or their Base64.
    #[track_caller]
    fn assert_key_is_nowhere(&self, said: &str) {
        let digits = self.key();
        let bytes: Vec<u8> = digits
            .as_bytes()
            .chunks(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).expect("digits");
                u8::from_str_radix(pair, 16).expect("hex")
            })
            .collect();
        // Base64 of the line, past its first group: that holds `1 `.
        let encoded = base64(self.kept("key").as_bytes());
        let forms: [&[u8]; 4] = [
            digits.as_bytes(),
            &bytes,
            &encoded.as_bytes()[4..40],
            &base64(&bytes).into_bytes()[..40],
        ];
        let mut texts = vec![("the output".to_owned(), said.as_bytes().to_vec())];
        let mut pending = vec![self.root.clone()];
        while let Some(path) = pending.pop() {
            if path == self.root.join("kept") {
                continue;
            }
            if path.is_dir() {
                let entries = fs::read_dir(&path).expect("listed");
                pending.extend(entries.map(|entry| entry.expect("entry").path()));
            } else {
                texts.push((
                    path.display().to_string(),
                    fs::read(&path).expect("readable"),
                ));
            }
        }
        for (name, text) in texts {
            for form in forms {
                assert!(
                    !text.windows(form.len()).any(|window| window == form),
                    "the key is in {name}"
                );
            }
        }
        for kept in ["arguments", "environment"] {
            assert!(!self.kept(kept).contains(&digits), "the key is in {kept}");
        }
    }

    /// Fails unless the command left no credential, nor a part of one.
    #[track_caller]
    fn assert_no_credential(&self) {
        if let Ok(left) = fs::read_dir(&self.places.store) {
            assert_eq!(left.count(), 0, "something is left");
        }
    }
}

/// A register of a TPM2 that nothing extended, as the kernel shows it.
const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn base64(bytes: &[u8]) -> String {
    let mut child = Command::new("base64")
        .arg("-w0")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("runs");
    let mut stdin = child.stdin.take().expect("piped");
    std::io::Write::write_all(&mut stdin, bytes).expect("written");
    drop(stdin);
    let output = child.wait_with_output().expect("ended");
    String::from_utf8(output.stdout).expect("text")
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("there").mode() & 0o7777
}

#[track_caller]
fn refusal(result: Result<Created, KeysError>) -> String {
    match result {
        Ok(created) => panic!("created: {created}"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn a_first_key_is_an_encrypted_credential_that_the_server_reads() {
    let host = TestHost::new();
    host.configure("log_level = \"trace\"\n");
    let said = host.init().expect("created").to_string();

    assert_eq!(mode(&host.credential()), 0o600);
    assert_eq!(mode(&host.places.store), 0o700);
    assert_eq!(fs::read_dir(&host.places.store).expect("listed").count(), 1);
    host.assert_key_is_nowhere(&said);
    assert!(said.contains(&host.credential().display().to_string()));
    assert!(said.contains("No Recovery bundle exists"), "{said}");
    assert!(
        said.contains("not a full copy of the disk"),
        "what FR-3 says without a TPM2: {said}"
    );
    // systemd deletes the secret of a host whose machine id changed.
    assert!(
        said.contains(&format!("Never change {MACHINE_ID}")),
        "{said}"
    );
    assert!(said.contains(HOST_SECRET), "{said}");
    assert!(
        !said.contains("LoadCredentialEncrypted"),
        "the unit loads this one: {said}"
    );

    // What systemd would hand the service.
    let decrypted = Command::new(&host.places.systemd_creds)
        .arg("decrypt")
        .stdin(fs::File::open(host.credential()).expect("open"))
        .output()
        .expect("runs");
    let credentials = host.root.join("credentials");
    fs::create_dir(&credentials).expect("created");
    fs::write(credentials.join(CREDENTIAL_NAME), decrypted.stdout).expect("written");
    let keys = MasterKeys::load(Some(&credentials), &CredentialName::default());
    assert_eq!(
        keys.unwrap_or_else(|error| panic!("{error}"))
            .current_generation()
            .get(),
        1
    );
}

#[test]
fn the_tool_is_run_with_fixed_arguments_and_without_an_environment() {
    let host = TestHost::new();
    host.configure("master_key_credential = \"other key\"\n");
    host.init().expect("created");
    assert!(host.places.store.join("other key").exists());
    let encrypt = "encrypt --name=other key --with-key=host - -";
    let decrypt = "decrypt --name=other key - -";
    let arguments = host.kept("arguments");
    assert_eq!(
        arguments.lines().collect::<Vec<_>>(),
        ["--version", encrypt, decrypt, encrypt, decrypt]
    );
    // What the shell of the script sets by itself.
    for line in host.kept("environment").lines() {
        assert!(
            ["PWD=", "SHLVL=", "_=", "OLDPWD="]
                .iter()
                .any(|own| line.starts_with(own)),
            "{line}"
        );
    }
    assert!(Path::new(SYSTEMD_CREDS).is_absolute());
}

#[test]
fn an_existing_credential_is_never_replaced_wherever_it_is() {
    let host = TestHost::new();
    host.init().expect("created");
    let first = fs::read(host.credential()).expect("read");
    let refused = refusal(host.init());
    assert!(
        refused.contains(&host.credential().display().to_string()),
        "{refused}"
    );
    assert_eq!(fs::read(host.credential()).expect("read"), first);

    for (index, _) in TestHost::new().places.other_stores.iter().enumerate() {
        let host = TestHost::new();
        let store = &host.places.other_stores[index];
        fs::create_dir_all(store).expect("created");
        // Even a link that leads nowhere for now.
        symlink("/nonexistent", store.join(CREDENTIAL_NAME)).expect("linked");
        let refused = refusal(host.init());
        assert!(
            refused.contains(&store.join(CREDENTIAL_NAME).display().to_string()),
            "{refused}"
        );
        host.assert_no_credential();
        assert_eq!(host.kept("arguments"), "", "the tool ran");
    }

    // One that cannot be looked at may be there.
    let host = TestHost::new();
    let store = &host.places.other_stores[0];
    symlink(store, store).expect("linked");
    let refused = refusal(host.init());
    assert!(refused.contains("cannot tell whether"), "{refused}");
    assert_eq!(host.kept("arguments"), "", "the tool ran");
}

#[test]
fn a_credential_the_unit_does_not_load_comes_with_what_makes_it_do_so() {
    let host = TestHost::new();
    host.configure("master_key_credential = 'other 100% key\\'\n");
    let said = host.init().expect("created").to_string();
    // The empty line drops the name of the unit; the others are doubled for
    // systemd.
    let drop_in =
        "[Service]\nLoadCredentialEncrypted=\nLoadCredentialEncrypted=other 100%% key\\\\\n";
    assert!(said.contains(drop_in), "{said}");
    assert!(
        said.contains("systemctl edit tabellarius.service"),
        "{said}"
    );
}

#[test]
fn a_data_directory_with_the_keys_of_a_server_gets_no_new_master_key() {
    let host = TestHost::new();
    fs::write(host.root.join("data").join(SERVER_KEYS_FILE), "keys").expect("written");
    let refused = refusal(host.init());
    assert!(refused.contains("holds the keys of a server"), "{refused}");
    host.assert_no_credential();
}

/// Of two commands at once, the first is done while the second has
/// `systemd-creds` at work.
#[test]
fn a_credential_that_appears_meanwhile_is_not_replaced() {
    let first =
        "trial || printf first > \"${KEPT%/kept}/etc/credstore.encrypted/tabellarius-master-key\"";
    let host = TestHost::with_tool("252", first, ":");
    let result = host.init();
    assert!(
        matches!(result, Err(KeysError::CredentialExists(_))),
        "{result:?}"
    );
    let left = fs::read_dir(&host.places.store).expect("listed").count();
    assert_eq!(left, 1);
    assert_eq!(fs::read(host.credential()).expect("read"), b"first");
}

#[test]
fn the_tool_has_no_core_file_to_leave() {
    // What the host allows, unless another test took it from the process.
    let limit = getrlimit(Resource::Core);
    let _ = setrlimit(
        Resource::Core,
        Rlimit {
            current: limit.maximum,
            maximum: limit.maximum,
        },
    );
    let host = TestHost::new();
    host.init().expect("created");
    // 0 stops a file, and not a program that the kernel hands the core to.
    // The shell counts in blocks of 512 bytes.
    let limit = getrlimit(Resource::Core);
    assert_eq!((limit.current, limit.maximum), (Some(1), Some(1)));
    for line in host.kept("core-limits").lines() {
        assert_eq!(line, "0 0");
    }
}

#[test]
fn a_key_whose_statement_cannot_be_shown_is_said_to_exist() {
    let host = TestHost::new();
    let created = host.init().expect("created");
    let mut full = fs::File::create("/dev/full").expect("open");
    let Err(failed) = crate::tell_created(&mut full, &created) else {
        panic!("written")
    };
    assert_ne!(failed.status, 0);
    let statement = created.to_string();
    assert!(failed.problem.contains(&statement), "{}", failed.problem);
    assert!(statement.contains(&host.credential().display().to_string()));
}

#[test]
fn a_secret_that_a_restart_empties_binds_no_credential() {
    let mut host = TestHost::new();
    // The directory is made by systemd when there is none yet.
    host.places.host_secret = PathBuf::from("/dev/shm/no/directory/credential.secret");
    let refused = refusal(host.init());
    assert!(refused.contains("temporary file system"), "{refused}");
    assert_eq!(host.kept("arguments"), "", "the tool ran");
    host.assert_no_credential();
}

#[test]
fn a_tool_that_goes_wrong_leaves_nothing_and_says_what_to_do() {
    let too_old = (SYSTEMD_VERSION_MIN - 1).to_string();
    let hangs = "exec sleep 600";
    // Only once it has the key: the trial went well.
    let with_the_key = |command: &str| format!("trial || {{ {command}; }}");
    let echoes = with_the_key("cat \"$KEPT/input\" >&2; exit 1");
    let killed = with_the_key("kill -9 $$");
    let floods = with_the_key("cat /dev/zero");
    let floods_and_succeeds =
        with_the_key("trap '' PIPE; head -c 100000 /dev/zero 2> /dev/null; exit 0");
    let decrypts_other = "[ ! -e \"$KEPT/key\" ] || { echo other; exit 0; }";
    for (version, encrypt, decrypt, expected) in [
        (too_old.as_str(), ":", ":", "or later"),
        ("unknown", ":", ":", "or later"),
        ("252", "echo no key >&2; exit 1", ":", "and said: no key"),
        ("252", hangs, ":", "did not end within"),
        ("252", ":", "exit 3", "exit status: 3"),
        ("252", echoes.as_str(), ":", "exit status: 1. No"),
        ("252", killed.as_str(), ":", "signal: 9"),
        ("252", floods.as_str(), ":", "No credential was written"),
        (
            "252",
            floods_and_succeeds.as_str(),
            ":",
            "wrote more than a credential",
        ),
        ("252", ":", decrypts_other, "did not decrypt to the key"),
    ] {
        let mut host = TestHost::with_tool(version, encrypt, decrypt);
        if encrypt == hangs {
            host.places.deadline = Duration::from_secs(1);
        }
        let refused = refusal(host.init());
        assert!(refused.contains(expected), "{expected}: {refused}");
        host.assert_no_credential();
        if !host.kept("key").is_empty() {
            host.assert_key_is_nowhere(&refused);
        }
    }

    let host = TestHost::new();
    fs::remove_file(&host.places.systemd_creds).expect("removed");
    let refused = refusal(host.init());
    assert!(refused.contains("install systemd"), "{refused}");
    host.assert_no_credential();
}

#[test]
fn the_oldest_version_of_systemd_that_does_is_taken() {
    let host = TestHost::with_tool(&SYSTEMD_VERSION_MIN.to_string(), ":", ":");
    host.init().expect("created");
}

/// A process that is traced stays after it was killed until its tracer lets
/// go, as one that is stuck in the kernel stays.
#[test]
fn a_tool_that_a_kill_does_not_end_does_not_hold_the_command() {
    let stays = r#"exec perl -e '
        syscall(157, 0x59616d61, -1, 0, 0, 0); # prctl(PR_SET_PTRACER, any)
        if (fork() == 0) {
            my $traced = syscall(101, 0x4206, getppid(), 0, 0); # PTRACE_SEIZE
            open(my $kept, ">", "$ARGV[0]/traced"); print $kept $traced; close($kept);
            sleep 60; exit;
        }
        sleep 600;' "$KEPT""#;
    let mut host = TestHost::with_tool("252", stays, ":");
    host.places.deadline = Duration::from_secs(2);
    let start = SystemClock.monotonic();
    let refused = refusal(host.init());
    assert!(refused.contains("did not end within"), "{refused}");
    assert_eq!(host.kept("traced"), "0", "the tool is not traced");
    let took = SystemClock.monotonic() - start;
    assert!(took < Duration::from_secs(30), "{took:?}");
}

#[test]
fn a_directory_that_others_write_or_that_is_none_gets_no_credential() {
    for (owner, mode) in [(0, 0o770), (0, 0o702), (65534, 0o700)] {
        let host = TestHost::new();
        fs::create_dir(&host.places.store).expect("created");
        fs::set_permissions(&host.places.store, Permissions::from_mode(mode)).expect("mode");
        chown(&host.places.store, Some(owner), None).expect("owner");
        let refused = refusal(host.init());
        assert!(refused.contains("root alone can write"), "{refused}");
        assert_eq!(fs::read_dir(&host.places.store).expect("listed").count(), 0);
    }

    let host = TestHost::new();
    fs::write(&host.places.store, "").expect("written");
    assert!(refusal(host.init()).contains("root alone can write"));

    // The kernel refuses to make a directory there, as on a read-only disk.
    let mut host = TestHost::new();
    host.places.store = PathBuf::from("/proc/self/credstore.encrypted");
    assert!(refusal(host.init()).contains("cannot write the credential"));
}

#[test]
fn the_tpm2_is_used_when_there_is_one_that_works() {
    let host = TestHost::new().with_tpm2(ZERO);
    let said = host.init().expect("created").to_string();
    assert!(
        said.contains("A copy of the disk alone does not reveal mail"),
        "{said}"
    );
    assert!(
        host.kept("arguments")
            .contains("--with-key=host+tpm2 --tpm2-pcrs=16")
    );

    let refuses = "case $* in *tpm2*) echo no driver >&2; exit 1 ;; esac";
    let host = TestHost::with_tool("252", refuses, ":").with_tpm2(ZERO);
    let said = host.init().expect("created").to_string();
    assert!(said.contains("cannot be used"), "{said}");
    assert!(said.contains("no driver"), "{said}");
    assert!(said.contains("not a full copy of the disk"), "{said}");
}

/// A credential bound to what a register holds now does not open once a
/// restart put it back to zero.
#[test]
fn a_debug_register_that_is_not_zero_binds_no_credential() {
    let extended = ZERO.replacen("00", "A1", 1);
    let host = TestHost::new().with_tpm2(&extended);
    let refused = refusal(host.init());
    assert!(refused.contains("Restart the host"), "{refused}");
    assert!(!host.kept("arguments").contains("encrypt"), "encrypted");
    host.assert_no_credential();

    // Not shown by the kernel, whole or in part, it may be anything.
    let without_banks = TestHost::new().with_tpm2(ZERO);
    fs::remove_dir_all(&without_banks.places.tpm2_registers).expect("removed");
    fs::create_dir(&without_banks.places.tpm2_registers).expect("created");
    let without_directory = TestHost::new().with_tpm2(ZERO);
    fs::remove_dir_all(&without_directory.places.tpm2_registers).expect("removed");
    let without_register = TestHost::new().with_tpm2(ZERO);
    let bank = without_register.places.tpm2_registers.join("pcr-sha1");
    fs::remove_file(bank.join(DEBUG_REGISTER)).expect("removed");
    for host in [
        without_banks,
        without_directory,
        without_register,
        TestHost::new().with_tpm2(""),
    ] {
        let said = host.init().expect("created").to_string();
        assert!(said.contains("cannot be used"), "{said}");
        assert!(said.contains("register"), "{said}");
        assert!(said.contains("not a full copy of the disk"), "{said}");
        assert!(!host.kept("arguments").contains("tpm2"), "{said}");
    }
}

#[test]
fn a_bootstrap_file_that_the_server_refuses_stops_the_command() {
    let host = TestHost::new();
    host.configure("unknown = 1\n");
    assert!(refusal(host.init()).contains("unknown key `unknown`"));
    fs::remove_file(host.config()).expect("removed");
    assert!(refusal(host.init()).contains("cannot be read"));
    host.assert_no_credential();
}
