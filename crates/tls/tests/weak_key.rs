//! A mail server with a key that is too short for anybody who checks it.

#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::Arc;

use tabellarius_tls::{CertificateCheck, ClientTls, Groups, PolicyText};
use tabellarius_types::SystemClock;
use tokio::net::TcpSocket;

/// A key `rustls` takes from nobody whose signature it checks. Nothing here makes
/// one, so the server is that of OpenSSL.
#[tokio::test]
async fn unchecked_a_server_with_an_rsa_key_of_1024_bits_has_mail_over_tls() {
    let folder = std::env::temp_dir().join(format!("tabellarius-rsa-1024-{}", std::process::id()));
    std::fs::create_dir_all(&folder).expect("made");
    let [key, certificate] = ["key.pem", "certificate.pem"].map(|file| {
        let path = folder.join(file);
        path.to_str().expect("text").to_owned()
    });
    let made = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:1024", "-nodes", "-days", "2",
        ])
        .args(["-subj", "/CN=old", "-keyout", &key, "-out", &certificate])
        .output()
        .expect("openssl is in the CI image");
    assert!(made.status.success(), "{made:?}");
    for version in ["-tls1_2", "-tls1_3"] {
        let mut server = Command::new("openssl")
            .args(["s_server", "-accept", "127.0.0.1:0", "-naccept", "1"])
            .args([version, "-cipher", "DEFAULT:@SECLEVEL=0"])
            .args(["-key", &key, "-cert", &certificate])
            .env("OPENSSL_CONF", "/dev/null")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("openssl is in the CI image");
        // Open to the end: it goes on saying things.
        let mut said = BufReader::new(server.stdout.take().expect("piped")).lines();
        let address = said.find_map(|line| {
            let line = line.expect("text");
            line.strip_prefix("ACCEPT ").map(str::to_owned)
        });
        let address = address.expect("it listens").parse().expect("an address");
        let client = ClientTls::new(Arc::new(PolicyText::default), Arc::new(SystemClock));
        let offer = client.offer(Groups::AsSet, true).expect("a policy");
        let socket = TcpSocket::new_v4().expect("made");
        let stream = socket.connect(address).await.expect("connected");
        let check = CertificateCheck::Nothing;
        let connecting = client.connect_to_mail_server(&offer, &check, "mx.example.net", stream);
        let connected = connecting.await;
        server.kill().expect("killed");
        server.wait().expect("ended");
        assert!(connected.is_ok(), "{version}: {:?}", connected.err());
    }
    std::fs::remove_dir_all(&folder).expect("removed");
}
