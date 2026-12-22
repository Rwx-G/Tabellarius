//! Listeners (143 with STARTTLS, 993 with implicit TLS), the TLS
//! configuration and the accounts, each with its scratch store and a
//! change signal that wakes IDLE sessions.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::log::{Log, Record};
use crate::session::{Session, Stream, TLS_HANDSHAKE_TIMEOUT};
use crate::store::Store;

pub struct Account {
    store: Mutex<Store>,
    changes: watch::Sender<u64>,
}

impl Account {
    pub fn lock(&self) -> MutexGuard<'_, Store> {
        self.store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Wakes every session of the account (IDLE reports at once; the
    /// others report at their next command).
    pub fn changed(&self) {
        self.changes.send_modify(|value| *value += 1);
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }
}

pub struct Accounts {
    directory: PathBuf,
    passwords: HashMap<String, String>,
    open: Mutex<HashMap<String, Arc<Account>>>,
}

impl Accounts {
    /// `users` is `name:password` pairs separated by spaces or commas.
    pub fn new(directory: &Path, users: &str) -> Result<Accounts, String> {
        let mut passwords = HashMap::new();
        for pair in users.split([' ', ',']).filter(|pair| !pair.is_empty()) {
            let (name, password) = pair
                .split_once(':')
                .ok_or_else(|| format!("user `{pair}` has no password"))?;
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._@-".contains(c))
            {
                return Err(format!("user name `{name}` is not allowed"));
            }
            passwords.insert(name.to_owned(), password.to_owned());
        }
        Ok(Accounts {
            directory: directory.to_owned(),
            passwords,
            open: Mutex::new(HashMap::new()),
        })
    }

    pub fn authenticate(&self, user: &str, password: &str) -> Option<Arc<Account>> {
        if self
            .passwords
            .get(user)
            .is_none_or(|expected| expected != password)
        {
            return None;
        }
        let mut open = self
            .open
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(account) = open.get(user) {
            return Some(Arc::clone(account));
        }
        let store = Store::open(&self.directory.join(format!("{user}.db"))).ok()?;
        let account = Arc::new(Account {
            store: Mutex::new(store),
            changes: watch::channel(0).0,
        });
        open.insert(user.to_owned(), Arc::clone(&account));
        Some(account)
    }
}

pub struct Shared {
    pub accounts: Accounts,
    pub tls: Arc<ServerConfig>,
    pub log: Log,
    connections: AtomicU64,
}

pub fn tls_config(cert: &Path, key: &Path) -> Result<ServerConfig, String> {
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
        .map_err(|error| format!("{}: {error}", cert.display()))?;
    let key =
        PrivateKeyDer::from_pem_file(key).map_err(|error| format!("{}: {error}", key.display()))?;
    ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|error| error.to_string())
}

pub struct Options {
    pub plain: Option<String>,
    pub tls: Option<String>,
    pub data: PathBuf,
    pub users: String,
    pub cert: PathBuf,
    pub key: PathBuf,
    pub log: Option<PathBuf>,
}

pub async fn serve(options: Options) -> Result<(), String> {
    std::fs::create_dir_all(&options.data).map_err(|error| error.to_string())?;
    let shared = Arc::new(Shared {
        accounts: Accounts::new(&options.data, &options.users)?,
        tls: Arc::new(tls_config(&options.cert, &options.key)?),
        log: Log::new(options.log.as_deref()).map_err(|error| error.to_string())?,
        connections: AtomicU64::new(0),
    });
    let mut tasks = Vec::new();
    for (address, implicit) in [(options.plain, false), (options.tls, true)] {
        let Some(address) = address else { continue };
        let listener = TcpListener::bind(&address)
            .await
            .map_err(|error| format!("{address}: {error}"))?;
        let mut record = Record::new("listen");
        record
            .str("address", &address)
            .bool("implicit_tls", implicit);
        shared.log.write(record);
        let shared = Arc::clone(&shared);
        tasks.push(tokio::spawn(accept_loop(listener, shared, implicit)));
    }
    for task in tasks {
        let _ = task.await;
    }
    Ok(())
}

async fn accept_loop(listener: TcpListener, shared: Arc<Shared>, implicit: bool) {
    let acceptor = TlsAcceptor::from(Arc::clone(&shared.tls));
    loop {
        let Ok((tcp, peer)) = listener.accept().await else {
            // Out of descriptors, mostly: back off instead of spinning.
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            continue;
        };
        let shared = Arc::clone(&shared);
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let connection = shared.connections.fetch_add(1, Ordering::Relaxed) + 1;
            let stream = if implicit {
                let handshake =
                    tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await;
                match handshake
                    .unwrap_or_else(|_| Err(std::io::Error::other("TLS handshake timed out")))
                {
                    Ok(tls) => Stream::Tls(Box::new(tls)),
                    Err(error) => {
                        let mut record = Record::new("tls-failure");
                        record
                            .num("conn", connection as i64)
                            .str("peer", &peer.ip().to_string())
                            .str("detail", &error.to_string());
                        shared.log.write(record);
                        return;
                    }
                }
            } else {
                Stream::Plain(tcp)
            };
            Session::new(shared, stream, implicit, connection, peer.ip().to_string())
                .run()
                .await;
        });
    }
}
