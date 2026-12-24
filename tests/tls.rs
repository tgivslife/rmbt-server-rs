use std::io::{Read, Write};
use std::sync::Arc;
use std::thread;

use rmbt_server::stream::Transport;
use rmbt_server::tls::build_tls_config;
use rustls::version::{TLS12, TLS13};
use rustls::{ProtocolVersion, SupportedProtocolVersion};

use crate::support::net::{TempFile, TestCert, tcp_pair};

/// Exchange a few bytes over TLS with a client that offers only `version`. Returns the
/// protocol version, or `None` if the connection was refused.
fn connect(
    tls13_only: bool,
    version: &'static SupportedProtocolVersion,
) -> Option<ProtocolVersion> {
    let cert = TestCert::new();
    let config = Arc::new(build_tls_config(cert.cert.path(), cert.key.path(), tls13_only).unwrap());
    let (client, server) = tcp_pair();
    let echo = thread::spawn(move || {
        let mut t = Transport::tls(server, config)?;
        let mut buf = [0u8; 4];
        t.read_exact(&mut buf)?;
        t.write_all(&buf)
    });

    let mut c = cert.client(client, &[version]);
    let mut buf = [0u8; 4];
    let answered = c
        .write_all(b"ping")
        .and_then(|()| c.read_exact(&mut buf))
        .is_ok();
    assert_eq!(echo.join().unwrap().is_ok(), answered);
    answered.then(|| {
        assert_eq!(&buf, b"ping");
        c.conn.protocol_version().unwrap()
    })
}

fn error(cert: &str, key: &str) -> String {
    build_tls_config(cert, key, false).unwrap_err().to_string()
}

#[test]
fn both_versions_are_accepted_by_default() {
    assert_eq!(connect(false, &TLS12), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(connect(false, &TLS13), Some(ProtocolVersion::TLSv1_3));
}

#[test]
fn tls13_only_refuses_tls12() {
    assert_eq!(connect(true, &TLS12), None);
    assert_eq!(connect(true, &TLS13), Some(ProtocolVersion::TLSv1_3));
}

#[test]
fn unusable_files_are_reported_with_their_path() {
    let good = TestCert::new();
    let text = TempFile::new("not a PEM file\n");
    let (cert, key, text) = (good.cert.path(), good.key.path(), text.path());

    assert!(error("no/such.pem", key).starts_with("cannot open cert file 'no/such.pem': "));
    assert_eq!(
        error(text, key),
        format!("no certificates found in '{text}'")
    );
    assert!(error(cert, "no/such.pem").starts_with("no usable private key in 'no/such.pem': "));
    assert!(error(cert, text).starts_with(&format!("no usable private key in '{text}': ")));
}

#[test]
fn a_key_of_another_certificate_is_refused() {
    let (one, other) = (TestCert::new(), TestCert::new());
    let (cert, key) = (one.cert.path(), other.key.path());
    let e = error(cert, key);
    assert!(
        e.starts_with(&format!(
            "cannot use certificate '{cert}' with key '{key}': "
        )),
        "{e}"
    );
}
