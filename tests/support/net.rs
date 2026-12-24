//! Local connections and a throwaway certificate for the tests.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rmbt_server::config::SecretKey;
use rmbt_server::stream::{detect_and_upgrade, Transport, Upgrade};
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned, SupportedProtocolVersion};

/// A connected pair of sockets: (client, server). Reads and writes give up after five
/// seconds, so that a mistake fails the test instead of hanging it.
pub fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    for s in [&client, &server] {
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_nodelay(true).unwrap();
    }
    (client, server)
}

/// Send one HTTP request over a plain connection and let the server handle it. Returns the
/// whole response, and the server's result: the log summary for `/ip` and `/version`, the kind of
/// stream after an upgrade. The client sends nothing after the request.
pub fn serve(request: &str, add_hsts: bool, keys: &[SecretKey]) -> (String, io::Result<String>) {
    let (mut client, server) = tcp_pair();
    thread::scope(|scope| {
        let served = scope.spawn(move || {
            detect_and_upgrade(Transport::plain(server), add_hsts, keys, 1).map(|done| match done {
                Upgrade::Rmbt(stream) => stream.kind_name().to_string(),
                Upgrade::IpCheck(summary) | Upgrade::Version(summary) => summary,
            })
        });
        client.write_all(request.as_bytes()).unwrap();
        let _ = client.shutdown(Shutdown::Write);
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        (response, served.join().unwrap())
    })
}

/// A file in the temporary directory that is removed again at the end of the test.
pub struct TempFile(PathBuf);

impl TempFile {
    pub fn new(content: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!("rmbt-server-{}-{}.pem", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, content).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &str {
        Path::to_str(&self.0).unwrap()
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A fresh self-signed certificate for `localhost`, with its files for the server and a
/// client that trusts it.
pub struct TestCert {
    pub cert: TempFile,
    pub key: TempFile,
    der: CertificateDer<'static>,
}

impl TestCert {
    pub fn new() -> Self {
        let made = rcgen::generate_simple_self_signed(["localhost".to_string()]).unwrap();
        Self {
            cert: TempFile::new(&made.cert.pem()),
            key: TempFile::new(&made.signing_key.serialize_pem()),
            der: made.cert.der().clone(),
        }
    }

    /// A TLS client on `tcp` that offers only `versions`.
    pub fn client(
        &self,
        tcp: TcpStream,
        versions: &[&'static SupportedProtocolVersion],
    ) -> StreamOwned<ClientConnection, TcpStream> {
        let mut roots = RootCertStore::empty();
        roots.add(self.der.clone()).unwrap();
        let config = ClientConfig::builder_with_protocol_versions(versions)
            .with_root_certificates(roots)
            .with_no_client_auth();
        let conn = ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap()).unwrap();
        StreamOwned::new(conn, tcp)
    }
}
