//! Local connections and a throwaway certificate for the tests.

use std::io::{self, Read, Write};
use std::iter;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use rmbt_server::config::SecretKey;
use rmbt_server::events::{ConnInfo, EventSink};
use rmbt_server::http::{Upgrade, detect_and_upgrade};
use rmbt_server::stream::{Stream, Transport};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::CertificateDer;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned, SupportedProtocolVersion,
};
use serde_json::Value;
use tungstenite::WebSocket;
use tungstenite::protocol::Role;

/// A connected pair of sockets: (client, server). Reads and writes give up after five
/// seconds, so that a mistake fails the test instead of hanging it.
pub fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = connect(listener.local_addr().unwrap());
    let (server, _) = listener.accept().unwrap();
    set_options(&server);
    (client, server)
}

/// A connection to `addr`, with the same timeouts. Tries again, as Windows ignores a client whose
/// port number was used for an upload shortly before. Each try gets another number.
pub fn connect(addr: SocketAddr) -> TcpStream {
    let client = iter::repeat_with(|| TcpStream::connect_timeout(&addr, Duration::from_secs(1)))
        .take(5)
        .find_map(Result::ok)
        .expect("no connection");
    set_options(&client);
    client
}

fn set_options(s: &TcpStream) {
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_nodelay(true).unwrap();
}

/// The address of the client in `conn_info`. The socket has another one, which must not matter.
pub const CLIENT_IP: &str = "203.0.113.42";

/// What the listener knows about a connection.
pub fn conn_info(sink: Option<EventSink>) -> ConnInfo {
    ConnInfo {
        id: 1,
        ip: CLIENT_IP.parse().unwrap(),
        client: "203.0.113.*".into(),
        tls: false,
        sink: sink.map(Arc::new),
    }
}

/// A raw stream on the server's side, and the client's socket.
pub fn raw() -> (TcpStream, Stream) {
    let (client, server) = tcp_pair();
    (client, Stream::raw(Transport::plain(server)))
}

/// A WebSocket stream on the server's side, and the client's WebSocket.
pub fn websocket() -> (WebSocket<TcpStream>, Stream) {
    let (client, server) = tcp_pair();
    (
        WebSocket::from_raw_socket(client, Role::Client, None),
        Stream::websocket(Transport::plain(server)),
    )
}

/// Receives the events of a sink, as a syslog collector would.
pub struct Collector(UdpSocket);

impl Collector {
    pub fn new() -> (EventSink, Self) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        (
            EventSink::new(socket.local_addr().unwrap()).unwrap(),
            Self(socket),
        )
    }

    pub fn addr(&self) -> String {
        self.0.local_addr().unwrap().to_string()
    }

    /// The next datagram.
    pub fn next(&self) -> String {
        let mut buf = [0u8; 4096];
        let n = self.0.recv(&mut buf).expect("no event received");
        String::from_utf8(buf[..n].to_vec()).unwrap()
    }
}

/// The message ID and the JSON body of the next event.
pub fn next_event(collector: &Collector) -> (String, Value) {
    let frame = collector.next();
    let fields: Vec<&str> = frame.splitn(8, ' ').collect();
    (
        fields[5].to_string(),
        serde_json::from_str(fields[7]).unwrap(),
    )
}

/// Send one HTTP request over a plain connection and let the server handle it. Returns the
/// whole response, and the server's result: the log summary for `/ip` and `/version`, the kind of
/// stream after an upgrade. The client sends nothing after the request.
pub fn serve(request: &str, add_hsts: bool, keys: &[SecretKey]) -> (String, io::Result<String>) {
    let (mut client, server) = tcp_pair();
    thread::scope(|scope| {
        let served = scope.spawn(move || {
            let conn = conn_info(None);
            detect_and_upgrade(Transport::plain(server), add_hsts, keys, &conn).map(|done| {
                match done {
                    Upgrade::Rmbt(stream) => stream.kind_name().to_string(),
                    Upgrade::IpCheck(summary) | Upgrade::Version(summary) => summary,
                }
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
        let name = format!(
            "rmbt-server-{}-{}.pem",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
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
        let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let conn =
            ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap()).unwrap();
        StreamOwned::new(conn, tcp)
    }
}
