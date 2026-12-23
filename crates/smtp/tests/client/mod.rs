//! The side of the peer once it is told to start the handshake.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tabellarius_tls::{ClientStream, ClientTls, ConnectError, PolicyText, TrustAnchors};
use tabellarius_types::ManualClock;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::support::{MAIL_HOST, NOW_UNIX_MS};

/// Makes the handshake with [`MAIL_HOST`], whose `certificate` it knows. The
/// client has a clock of its own.
pub async fn connect<S>(certificate: &str, stream: S) -> Result<ClientStream<S>, ConnectError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = format!("tabellarius-smtp-anchor-{}-{number}", std::process::id());
    let file = std::env::temp_dir().join(name);
    std::fs::write(&file, certificate).expect("written");
    let anchors = TrustAnchors::read(&file).await.expect("an anchor");
    std::fs::remove_file(&file).expect("removed");
    let clock = Arc::new(ManualClock::new(NOW_UNIX_MS));
    ClientTls::new(Arc::new(PolicyText::default), clock)
        .connect(&anchors, MAIL_HOST, stream)
        .await
}
