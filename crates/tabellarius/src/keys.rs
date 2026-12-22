//! `tabellarius keys init`: the Master key of a new host (AD-30, FR-3).
//!
//! The key is made here, encrypted by `systemd-creds` and written as an
//! encrypted credential, where systemd finds it for the service. In clear it
//! only ever goes through a pipe, to and from `systemd-creds`.
//!
//! # Nothing half done
//!
//! The credential is written to a file without a name (`O_TMPFILE`), synced,
//! and decrypted again; only then does it get its name, in one step that
//! refuses a name already taken. So whatever stops the command leaves no
//! credential or a good one, and of two commands at once one succeeds.
//!
//! # What `systemd-creds` complains about
//!
//! It is shown for a trial with a text that is no secret, made first. What it
//! says while it holds the key is dropped: nothing proves that the key is not
//! in it.
//!
//! # The TPM2
//!
//! The credential is bound to the debug register of the TPM2 (PCR 16), which
//! no firmware measures into, in place of the state of Secure Boot, the
//! default: an update of the firmware changes that state, and while no
//! Recovery bundle exists the data would be lost with it. No register at all
//! is not an option: systemd 252 then writes a credential it cannot read.
//!
//! Whoever can open the TPM2 can extend that register, and a restart puts it
//! back to zero. So it has to be zero when the credential is made: one bound
//! to another value would open until the next restart, and never again.
//!
//! # The secret of the host
//!
//! With or without a TPM2, the credential opens with [`HOST_SECRET`]. It
//! holds a value made from [`MACHINE_ID`], and `systemd` deletes it when the
//! two no longer agree, even to decrypt (`get_credential_host_secret` in its
//! `creds-util.c`).

use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File, Permissions};
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use rustix::fs::{AtFlags, CWD, FsWord, Mode, OFlags};
use rustix::process::{Resource, Rlimit};
use tabellarius_crypto::{CREDENTIAL_NAME, CredentialName, CryptoError, NewMasterKey};
use tabellarius_store::SERVER_KEYS_FILE;
use tabellarius_types::limits::{SYSTEMD_CREDS_DEADLINE, SYSTEMD_CREDS_OUTPUT_MAX_BYTES};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use zeroize::Zeroizing;

use crate::bootstrap::{Bootstrap, BootstrapError};

/// Where systemd has its tool.
const SYSTEMD_CREDS: &str = "/usr/bin/systemd-creds";

/// The first version that looks for a credential named without a path in
/// [`CREDENTIAL_STORE`], as the unit names it.
pub(crate) const SYSTEMD_VERSION_MIN: u32 = 251;

/// Where the encrypted credential is written.
pub(crate) const CREDENTIAL_STORE: &str = "/etc/credstore.encrypted";

/// Where systemd looks for a credential named without a path, besides
/// [`CREDENTIAL_STORE`]: in the clear, encrypted, and given to the system by
/// what started it (systemd.exec(5), `LoadCredential=`).
const OTHER_STORES: &[&str] = &[
    "/etc/credstore",
    "/run/credstore",
    "/run/credstore.encrypted",
    "/usr/local/lib/credstore",
    "/usr/local/lib/credstore.encrypted",
    "/usr/lib/credstore",
    "/usr/lib/credstore.encrypted",
    "/run/credentials/@system",
    "/run/credentials/@encrypted",
];

/// The TPM2 of the host, when it has one.
const TPM2_DEVICE: &str = "/dev/tpmrm0";

/// Where the kernel shows its registers: a directory for each bank, a file
/// for each register.
const TPM2_REGISTERS: &str = "/sys/class/tpm/tpm0";
const REGISTER_BANK_PREFIX: &str = "pcr-";

/// The register the credential is bound to.
const DEBUG_REGISTER: &str = "16";

/// The key of the host `systemd-creds` makes when there is none.
pub(crate) const HOST_SECRET: &str = "/var/lib/systemd/credential.secret";

/// What that key is held to.
pub(crate) const MACHINE_ID: &str = "/etc/machine-id";

/// The file systems a restart empties, `tmpfs` and `ramfs`, by their numbers
/// in `linux/magic.h`.
const TEMPORARY_FILE_SYSTEMS: &[FsWord] = &[0x0102_1994, 0x8584_58f6];

/// The bytes a core file may have. The kernel hands a core to the program
/// that `kernel.core_pattern` names even when the limit is 0, and to none
/// when it is 1 (`fs/coredump.c`); no file is that small.
pub(crate) const CORE_FILE_MAX_BYTES: u64 = 1;

const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
const WRITABLE_BY_OTHERS: u32 = 0o022;

/// The part of a complaint of `systemd-creds` that is shown, in characters.
const COMPLAINT_SHOWN_MAX: usize = 600;

/// What the trial encrypts.
const TRIAL_TEXT: &[u8] = b"tabellarius trial";

/// The files of the host the command works with.
pub(crate) struct Places {
    systemd_creds: PathBuf,
    store: PathBuf,
    other_stores: Vec<PathBuf>,
    tpm2_device: PathBuf,
    tpm2_registers: PathBuf,
    host_secret: PathBuf,
    deadline: Duration,
}

impl Places {
    /// Those of a real host.
    pub(crate) fn of_the_host() -> Self {
        Self {
            systemd_creds: PathBuf::from(SYSTEMD_CREDS),
            store: PathBuf::from(CREDENTIAL_STORE),
            other_stores: OTHER_STORES.iter().map(PathBuf::from).collect(),
            tpm2_device: PathBuf::from(TPM2_DEVICE),
            tpm2_registers: PathBuf::from(TPM2_REGISTERS),
            host_secret: PathBuf::from(HOST_SECRET),
            deadline: SYSTEMD_CREDS_DEADLINE,
        }
    }
}

/// Why there is no new Master key. No credential was written, nor a part of
/// one. The empty directory of the credential may be there, and the secret of
/// the host, which the trial makes `systemd-creds` create.
#[derive(Debug, thiserror::Error)]
pub(crate) enum KeysError {
    #[error("only root can create the Master key: run the command as root")]
    NotRoot,
    #[error(transparent)]
    Bootstrap(#[from] BootstrapError),
    #[error(
        "{} exists already, and a Master key is never replaced: without it, everything encrypted under it is lost",
        .0.display()
    )]
    CredentialExists(PathBuf),
    #[error(
        "{} holds the keys of a server, which only the Master key it was made with opens: put that credential back",
        .0.display()
    )]
    DataExists(PathBuf),
    #[error("cannot tell whether {} exists: {source}", path.display())]
    Unknown {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(
        "{} is not there: install systemd {SYSTEMD_VERSION_MIN} or later",
        .0.display()
    )]
    ToolAbsent(PathBuf),
    #[error(
        "this host has systemd {found}: the credential needs systemd {SYSTEMD_VERSION_MIN} or later"
    )]
    TooOld { found: String },
    #[error(
        "{} is on a temporary file system: the secret that opens the credential would be gone after a restart. Put that directory on a disk",
        .0.display()
    )]
    SecretNotKept(PathBuf),
    #[error("cannot forbid a core file, which would hold the key: {0}")]
    CoreFile(#[source] io::Error),
    #[error(
        "the debug register of the TPM2 (PCR {DEBUG_REGISTER}) is not zero: something extended it since the start of the host, and a credential made now would not open after the next one. Restart the host and run the command again"
    )]
    RegisterExtended,
    #[error("systemd-creds cannot protect a credential on this host: {0}")]
    Trial(RunError),
    #[error(
        "systemd-creds encrypted a trial text, and not the Master key: {0}. No credential was written: run the command again"
    )]
    Run(RunError),
    #[error(
        "the credential did not decrypt to the key it was made from, and was not kept: run the command again"
    )]
    ReadBack,
    #[error("{} is no directory that root alone can write: correct its owner and mode", .0.display())]
    StoreNotPrivate(PathBuf),
    #[error("cannot write the credential in {}: {source}", directory.display())]
    Write {
        directory: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot make a random key")]
    Random(#[from] CryptoError),
    #[error("cannot start: {0}")]
    Start(#[source] io::Error),
}

/// Why one run of `systemd-creds` gave nothing.
#[derive(Debug, thiserror::Error)]
pub(crate) enum RunError {
    #[error("it cannot be run: {0}")]
    Spawn(#[source] io::Error),
    #[error("it did not end within {} s", .0.as_secs())]
    Hung(Duration),
    #[error("it ended with {status}{complaint}")]
    Failed {
        status: ExitStatus,
        complaint: Complaint,
    },
    #[error("it cannot be read: {0}")]
    Io(#[source] io::Error),
    #[error("it wrote more than a credential")]
    TooMuch,
    #[error("it does not give back what it encrypted")]
    NotGivenBack,
}

/// Why the TPM2 of the host is not used.
#[derive(Debug, thiserror::Error)]
enum Tpm2Unusable {
    #[error(
        "the kernel does not show its register {DEBUG_REGISTER}, which has to be zero for the credential to open after a restart: {0}"
    )]
    Register(#[source] io::Error),
    #[error("systemd-creds cannot use it: {0}")]
    Trial(#[source] RunError),
}

/// What `systemd-creds` said, on one line and without control characters.
#[derive(Debug, Default)]
pub(crate) struct Complaint(String);

impl Complaint {
    fn read(bytes: &[u8]) -> Self {
        let text = String::from_utf8_lossy(bytes);
        let words: Vec<&str> = text
            .split(|character: char| character.is_control() || character.is_whitespace())
            .filter(|word| !word.is_empty())
            .collect();
        // The cause comes last.
        let line = words.join(" ");
        let cut = line
            .char_indices()
            .rev()
            .nth(COMPLAINT_SHOWN_MAX - 1)
            .map_or(0, |(index, _)| index);
        Self(line[cut..].to_owned())
    }
}

impl fmt::Display for Complaint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return Ok(());
        }
        write!(formatter, ", and said: {}", self.0)
    }
}

/// What opens the credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Binding {
    Host,
    HostAndTpm2,
}

impl Binding {
    fn options(self) -> Vec<String> {
        match self {
            Binding::Host => vec!["--with-key=host".to_owned()],
            Binding::HostAndTpm2 => vec![
                "--with-key=host+tpm2".to_owned(),
                format!("--tpm2-pcrs={DEBUG_REGISTER}"),
            ],
        }
    }
}

/// A Master key that was created.
#[derive(Debug)]
pub(crate) struct Created {
    credential: PathBuf,
    name: CredentialName,
    binding: Binding,
    /// Why the TPM2 of the host is not used, when it has one.
    tpm2_unusable: Option<Tpm2Unusable>,
}

/// What the Operator has to know, once.
impl fmt::Display for Created {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            formatter,
            "The Master key is created, generation 1, as the encrypted credential {}.\n",
            self.credential.display()
        )?;
        if self.name.as_str() != CREDENTIAL_NAME {
            // `%` starts a specifier there, and `\` an escape.
            let name = self.name.as_str().replace('\\', "\\\\").replace('%', "%%");
            writeln!(
                formatter,
                "The unit loads the credential {CREDENTIAL_NAME}, not this one. Before the service starts, run `systemctl edit tabellarius.service` and write:\n\n[Service]\nLoadCredentialEncrypted=\nLoadCredentialEncrypted={name}\n"
            )?;
        }
        if let Some(reason) = &self.tpm2_unusable {
            writeln!(
                formatter,
                "This host has a TPM2 that cannot be used, so the credential is not bound to it: {reason}.\n"
            )?;
        }
        match self.binding {
            Binding::Host => writeln!(
                formatter,
                "It opens with {HOST_SECRET}, a secret on the disk of this host. Encryption at rest then protects backups and deleted accounts, but not a full copy of the disk.\n"
            )?,
            Binding::HostAndTpm2 => writeln!(
                formatter,
                "It opens with the TPM2 of this host and {HOST_SECRET} together. A copy of the disk alone does not reveal mail.\n"
            )?,
        }
        writeln!(
            formatter,
            "Never change {MACHINE_ID} from now on: systemd deletes {HOST_SECRET} when that file has changed, and the credential does not open again.\n"
        )?;
        writeln!(
            formatter,
            "No Recovery bundle exists for this key: this version cannot make one. If this host is lost, or what opens the credential, the data directory cannot be read again, and it cannot be restored on another host."
        )
    }
}

/// Creates the Master key of this host, whose bootstrap file is `config`.
pub(crate) fn init(config: &Path, places: &Places) -> Result<Created, KeysError> {
    if !rustix::process::geteuid().is_root() {
        return Err(KeysError::NotRoot);
    }
    let bootstrap = Bootstrap::load(config)?;
    let name = &bootstrap.master_key_credential;
    let credential = places.store.join(name.as_str());
    let others = places.other_stores.iter();
    for path in others
        .map(|store| store.join(name.as_str()))
        .chain([credential.clone()])
    {
        if exists(&path)? {
            return Err(KeysError::CredentialExists(path));
        }
    }
    if exists(&bootstrap.data_directory.join(SERVER_KEYS_FILE))? {
        return Err(KeysError::DataExists(bootstrap.data_directory));
    }
    if is_on_a_temporary_file_system(&places.host_secret)? {
        return Err(KeysError::SecretNotKept(places.host_secret.clone()));
    }
    // Before the key exists. `systemd-creds` inherits it.
    rustix::process::setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(CORE_FILE_MAX_BYTES),
            maximum: Some(CORE_FILE_MAX_BYTES),
        },
    )
    .map_err(|error| KeysError::CoreFile(error.into()))?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(KeysError::Start)?;
    let tool = Tool { places, name };
    let (binding, tpm2_unusable) = runtime.block_on(tool.choose_binding())?;

    let destination = Destination::prepare(&places.store)?;
    let key = NewMasterKey::generate()?;
    let encrypted = runtime
        .block_on(tool.encrypt(binding, key.expose_credential(), Stdio::null()))
        .map_err(KeysError::Run)?;
    let unwritten = |source| KeysError::Write {
        directory: places.store.clone(),
        source,
    };
    let mut file = destination.write(&encrypted).map_err(unwritten)?;
    let written = read_back(&mut file).map_err(unwritten)?;
    let decrypted = runtime
        .block_on(tool.decrypt(&written, Stdio::null()))
        .map_err(KeysError::Run)?;
    if !key.is_held_by(&decrypted) {
        return Err(KeysError::ReadBack);
    }
    destination.publish(&file, &credential).map_err(|source| {
        if source.kind() == io::ErrorKind::AlreadyExists {
            KeysError::CredentialExists(credential.clone())
        } else {
            unwritten(source)
        }
    })?;
    Ok(Created {
        credential,
        name: name.clone(),
        binding,
        tpm2_unusable,
    })
}

/// Whether a restart empties the file system that `path` is on, or would be
/// on once its directories are made. `systemd-creds` refuses one by itself
/// only while the choice of the key is its own.
fn is_on_a_temporary_file_system(path: &Path) -> Result<bool, KeysError> {
    for directory in path.ancestors().skip(1) {
        match rustix::fs::statfs(directory) {
            Ok(file_system) => return Ok(TEMPORARY_FILE_SYSTEMS.contains(&file_system.f_type)),
            Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                return Err(KeysError::Unknown {
                    path: directory.to_path_buf(),
                    source: error.into(),
                });
            }
        }
    }
    Ok(false)
}

/// Whether [`DEBUG_REGISTER`] is zero in every bank that `registers` shows.
fn register_is_zero(registers: &Path) -> io::Result<bool> {
    let mut banks = 0;
    let mut is_zero = true;
    for entry in fs::read_dir(registers)? {
        let entry = entry?;
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with(REGISTER_BANK_PREFIX)
        {
            continue;
        }
        let value = fs::read_to_string(entry.path().join(DEBUG_REGISTER))?;
        let digits = value.trim();
        if digits.is_empty() {
            return Err(io::Error::other("a bank gives no value"));
        }
        banks += 1;
        is_zero &= digits.bytes().all(|digit| digit == b'0');
    }
    if banks == 0 {
        return Err(io::Error::other("it shows no bank"));
    }
    Ok(is_zero)
}

/// Whether anything has the name `path`, a dangling link included.
fn exists(path: &Path) -> Result<bool, KeysError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(source) => Err(KeysError::Unknown {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// `systemd-creds` for the credential `name`.
struct Tool<'a> {
    places: &'a Places,
    name: &'a CredentialName,
}

impl Tool<'_> {
    /// Finds out with a trial text what a credential can be bound to: to the
    /// TPM2 when there is one that works, or else why not.
    async fn choose_binding(&self) -> Result<(Binding, Option<Tpm2Unusable>), KeysError> {
        self.check_version().await?;
        let mut tpm2_unusable = None;
        if self.places.tpm2_device.exists() {
            tpm2_unusable = match register_is_zero(&self.places.tpm2_registers) {
                Err(error) => Some(Tpm2Unusable::Register(error)),
                Ok(false) => return Err(KeysError::RegisterExtended),
                Ok(true) => match self.try_out(Binding::HostAndTpm2).await {
                    Ok(()) => return Ok((Binding::HostAndTpm2, None)),
                    Err(error) => Some(Tpm2Unusable::Trial(error)),
                },
            };
        }
        self.try_out(Binding::Host)
            .await
            .map_err(KeysError::Trial)?;
        Ok((Binding::Host, tpm2_unusable))
    }

    async fn check_version(&self) -> Result<(), KeysError> {
        let answer = self
            .run(&[OsStr::new("--version")], &[], Stdio::piped())
            .await
            .map_err(|error| match error {
                RunError::Spawn(source) if source.kind() == io::ErrorKind::NotFound => {
                    KeysError::ToolAbsent(self.places.systemd_creds.clone())
                }
                error => KeysError::Trial(error),
            })?;
        // `systemd 252 (252.39-1)`, then its features.
        let text = String::from_utf8_lossy(&answer);
        let version = text.split_whitespace().nth(1).unwrap_or("unknown");
        let digits = version
            .split(|character: char| !character.is_ascii_digit())
            .next()
            .unwrap_or_default();
        if digits
            .parse()
            .is_ok_and(|major: u32| major >= SYSTEMD_VERSION_MIN)
        {
            return Ok(());
        }
        Err(KeysError::TooOld {
            found: version.chars().filter(|c| !c.is_control()).collect(),
        })
    }

    /// Encrypts and decrypts a text that is no secret.
    async fn try_out(&self, binding: Binding) -> Result<(), RunError> {
        let encrypted = self.encrypt(binding, TRIAL_TEXT, Stdio::piped()).await?;
        let decrypted = self.decrypt(&encrypted, Stdio::piped()).await?;
        if *decrypted == TRIAL_TEXT {
            Ok(())
        } else {
            Err(RunError::NotGivenBack)
        }
    }

    async fn encrypt(
        &self,
        binding: Binding,
        input: &[u8],
        complaints: Stdio,
    ) -> Result<Zeroizing<Vec<u8>>, RunError> {
        let options = binding.options();
        let options: Vec<&OsStr> = options.iter().map(OsStr::new).collect();
        self.transform("encrypt", &options, input, complaints).await
    }

    async fn decrypt(
        &self,
        input: &[u8],
        complaints: Stdio,
    ) -> Result<Zeroizing<Vec<u8>>, RunError> {
        self.transform("decrypt", &[], input, complaints).await
    }

    /// Runs `verb` from its standard input to its standard output.
    async fn transform(
        &self,
        verb: &str,
        options: &[&OsStr],
        input: &[u8],
        complaints: Stdio,
    ) -> Result<Zeroizing<Vec<u8>>, RunError> {
        let name = format!("--name={}", self.name);
        let mut arguments = vec![OsStr::new(verb), OsStr::new(&name)];
        arguments.extend(options);
        arguments.extend([OsStr::new("-"), OsStr::new("-")]);
        self.run(&arguments, input, complaints).await
    }

    /// What the tool writes when it is run with `arguments` and gets `input`.
    /// It is killed at the deadline, and given as much time again to end: one
    /// that is stuck in the kernel is left there.
    async fn run(
        &self,
        arguments: &[&OsStr],
        input: &[u8],
        complaints: Stdio,
    ) -> Result<Zeroizing<Vec<u8>>, RunError> {
        let mut child = Command::new(&self.places.systemd_creds)
            .args(arguments)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(complaints)
            .kill_on_drop(true)
            .spawn()
            .map_err(RunError::Spawn)?;
        let (stdin, stdout, stderr) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let giving = async move {
            if let Some(mut stdin) = stdin {
                // One that ends without reading says why by its status.
                let _ = stdin.write_all(input).await;
            }
        };
        let running = async {
            let ((), output, complaint) = tokio::join!(giving, read_all(stdout), read_all(stderr));
            Ok::<_, io::Error>((child.wait().await?, output, complaint))
        };
        let deadline = self.places.deadline;
        let ended = tokio::time::timeout(deadline, running).await;
        let Ok(ended) = ended else {
            let _ = tokio::time::timeout(deadline, child.kill()).await;
            return Err(RunError::Hung(deadline));
        };
        let (status, output, complaint) = ended.map_err(RunError::Io)?;
        if !status.success() {
            return Err(RunError::Failed {
                status,
                complaint: complaint
                    .map_or_else(|_| Complaint::default(), |bytes| Complaint::read(&bytes)),
            });
        }
        output
    }
}

/// Everything `source` gives, in one buffer that is never moved: it may be
/// the key.
async fn read_all(source: Option<impl AsyncRead + Unpin>) -> Result<Zeroizing<Vec<u8>>, RunError> {
    let mut buffer = Zeroizing::new(vec![0; SYSTEMD_CREDS_OUTPUT_MAX_BYTES]);
    let mut filled = 0;
    if let Some(mut source) = source {
        loop {
            if filled == buffer.len() {
                return Err(RunError::TooMuch);
            }
            match source.read(&mut buffer[filled..]).await {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(error) => return Err(RunError::Io(error)),
            }
        }
    }
    buffer.truncate(filled);
    Ok(buffer)
}

/// The directory of the credential. Made when there is none, it stays
/// without a credential in it: another command may be about to name one
/// there.
struct Destination {
    directory: File,
}

impl Destination {
    fn prepare(path: &Path) -> Result<Self, KeysError> {
        let unwritten = |source| KeysError::Write {
            directory: path.to_path_buf(),
            source,
        };
        match fs::DirBuilder::new().mode(DIRECTORY_MODE).create(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(unwritten(error)),
        }
        let directory = File::open(path).map_err(unwritten)?;
        let metadata = directory.metadata().map_err(unwritten)?;
        let is_private =
            metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & WRITABLE_BY_OTHERS == 0;
        if !is_private {
            return Err(KeysError::StoreNotPrivate(path.to_path_buf()));
        }
        // Whoever made it, perhaps only now.
        if let Some(parent) = path.parent() {
            File::open(parent)
                .and_then(|parent| parent.sync_all())
                .map_err(unwritten)?;
        }
        Ok(Self { directory })
    }

    /// Writes `content` to a synced file without a name, which is gone with
    /// the process.
    fn write(&self, content: &[u8]) -> io::Result<File> {
        let file: OwnedFd = rustix::fs::openat(
            &self.directory,
            ".",
            OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::from_raw_mode(FILE_MODE),
        )?;
        let mut file = File::from(file);
        file.set_permissions(Permissions::from_mode(FILE_MODE))?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(file)
    }

    /// Gives `file` the name `path`, which nothing may have.
    fn publish(self, file: &File, path: &Path) -> io::Result<()> {
        let own = format!("/proc/self/fd/{}", file.as_raw_fd());
        rustix::fs::linkat(CWD, own, CWD, path, AtFlags::SYMLINK_FOLLOW)?;
        if let Err(error) = self.directory.sync_all() {
            // It may not outlast a power cut, so it must not be used.
            fs::remove_file(path)?;
            return Err(error);
        }
        Ok(())
    }
}

fn read_back(file: &mut File) -> io::Result<Vec<u8>> {
    let mut written = Vec::new();
    file.rewind()?;
    file.read_to_end(&mut written)?;
    Ok(written)
}

#[cfg(test)]
#[path = "keys_tests.rs"]
mod tests;
