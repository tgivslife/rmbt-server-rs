use std::io::{ErrorKind, Read, Write};
use std::sync::Arc;
use std::thread;

use rmbt_server::stream::{Transport, canonical};
use rmbt_server::tls::build_tls_config;
use rustls::version::TLS13;

use crate::support::net::{TestCert, tcp_pair};

#[test]
fn plain_passes_bytes_through_and_knows_its_peer() {
    let (mut client, server) = tcp_pair();
    let mut t = Transport::plain(server);
    assert_eq!(t.peer_addr(), Some(client.local_addr().unwrap()));

    client.write_all(b"abc").unwrap();
    let mut buf = [0u8; 3];
    t.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"abc");

    t.write_all(b"defg").unwrap();
    t.close(); // nothing to do for plain TCP
    drop(t);
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"defg");
}

#[test]
fn a_mapped_ipv4_address_becomes_ipv4() {
    for (given, expected) in [
        ("[::ffff:203.0.113.42]:443", "203.0.113.42:443"),
        ("203.0.113.42:443", "203.0.113.42:443"),
        ("[2001:db8::1]:443", "[2001:db8::1]:443"),
        ("[fe80::1%3]:443", "[fe80::1%3]:443"),
    ] {
        assert_eq!(
            canonical(given.parse().unwrap()),
            expected.parse().unwrap(),
            "{given}"
        );
    }
}

/// Send "done" over TLS, with or without `close()`, and return how the client's read ends.
fn end_of_tls_stream(close: bool) -> Result<Vec<u8>, ErrorKind> {
    let cert = TestCert::new();
    let config = Arc::new(build_tls_config(cert.cert.path(), cert.key.path(), false).unwrap());
    let (client, server) = tcp_pair();
    let addr = client.local_addr().unwrap();
    let sender = thread::spawn(move || {
        let mut t = Transport::tls(server, config).unwrap();
        assert_eq!(t.peer_addr(), Some(addr));
        t.write_all(b"done").unwrap();
        if close {
            t.close();
        }
    });
    let mut got = Vec::new();
    let end = cert.client(client, &[&TLS13]).read_to_end(&mut got);
    sender.join().unwrap();
    assert_eq!(got, b"done");
    end.map(|_| got).map_err(|e| e.kind())
}

#[test]
fn close_ends_a_tls_stream_cleanly() {
    assert_eq!(end_of_tls_stream(true), Ok(b"done".to_vec()));
    assert_eq!(end_of_tls_stream(false), Err(ErrorKind::UnexpectedEof));
}

/// As in the original: the handshake happens on the first read or write, so a client that
/// does not speak TLS is noticed only there, not in `Transport::tls`.
#[test]
fn a_failed_handshake_shows_on_the_first_read() {
    let cert = TestCert::new();
    let config = Arc::new(build_tls_config(cert.cert.path(), cert.key.path(), false).unwrap());
    let (mut client, server) = tcp_pair();
    client.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    let mut t = Transport::tls(server, config).expect("no handshake yet");
    assert_eq!(
        t.read(&mut [0u8; 1]).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
}
