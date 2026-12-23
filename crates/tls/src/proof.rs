//! What shows that a peer is served over TLS.

use crate::server::ServerStream;

/// Shows that a peer is served over TLS: whoever asks for one cannot be
/// called from a connection in plaintext (AD-12). It is made from the
/// connection itself, once its handshake is over, and from nothing else.
///
/// It can be neither cloned nor copied, so each holder got it from a
/// connection or borrows it.
///
/// ```
/// use tabellarius_tls::{ServerStream, TlsProof};
///
/// fn sign_in(_transport: &TlsProof) {}
///
/// fn serve<S>(stream: &ServerStream<S>) {
///     if let Some(proof) = TlsProof::of(stream) {
///         sign_in(&proof);
///     }
/// }
/// ```
///
/// Without a connection there is none: making one does not compile,
///
/// ```compile_fail
/// use tabellarius_tls::TlsProof;
///
/// fn sign_in(_transport: &TlsProof) {}
///
/// sign_in(&TlsProof { _handshake_over: () });
/// ```
///
/// nor does taking a connection in plaintext for one over TLS,
///
/// ```compile_fail
/// use tabellarius_tls::TlsProof;
///
/// fn sign_in(_transport: &TlsProof) {}
///
/// fn serve(stream: &tokio::net::TcpStream) {
///     if let Some(proof) = TlsProof::of(stream) {
///         sign_in(&proof);
///     }
/// }
/// ```
///
/// nor keeping a copy of one:
///
/// ```compile_fail
/// fn keep(proof: &tabellarius_tls::TlsProof) -> tabellarius_tls::TlsProof {
///     proof.clone()
/// }
/// ```
#[derive(Debug)]
pub struct TlsProof {
    _handshake_over: (),
}

impl TlsProof {
    /// The proof `stream` gives; none before its handshake is over.
    pub fn of<S>(stream: &ServerStream<S>) -> Option<Self> {
        let (_, connection) = stream.get_ref();
        (!connection.is_handshaking()).then_some(Self {
            _handshake_over: (),
        })
    }
}
