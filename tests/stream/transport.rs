use std::io::{self, ErrorKind, IoSlice, Read, Write};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rmbt_server::config::constants::{MAX_HEAD_SIZE, MAX_WRITE_SIZE};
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

/// Otherwise each part would become a TLS record of its own.
#[test]
fn several_parts_are_written_at_once() {
    let cert = TestCert::new();
    let config = Arc::new(build_tls_config(cert.cert.path(), cert.key.path(), false).unwrap());
    // The last is the most a download writes at once, with the head of a WebSocket message.
    for (over_tls, size) in [(false, 30_000), (true, 30_000), (true, MAX_WRITE_SIZE)] {
        let (head, data, last) = (vec![1; MAX_HEAD_SIZE], vec![2; size - 1], vec![3; 1]);
        let all = [&head[..], &data, &last].concat();
        let (mut client, server) = tcp_pair();
        let mut got = vec![0; all.len()];
        thread::scope(|scope| {
            let writer = scope.spawn(|| {
                let mut t = if over_tls {
                    Transport::tls(server, config.clone()).unwrap()
                } else {
                    Transport::plain(server)
                };
                let parts = [&head, &data, &last].map(|part| IoSlice::new(part));
                t.write_vectored(&parts).unwrap()
            });
            let read = if over_tls {
                cert.client(client, &[&TLS13]).read_exact(&mut got)
            } else {
                client.read_exact(&mut got)
            };
            assert_eq!(writer.join().unwrap(), all.len());
            read.unwrap();
        });
        assert!(got == all, "{over_tls} {size}");
    }
}

/// TLS keeps quiet about a write that failed, and tries again with the next one.
#[test]
fn after_a_timeout_a_tls_connection_does_not_go_on() {
    let cert = TestCert::new();
    let config = Arc::new(build_tls_config(cert.cert.path(), cert.key.path(), false).unwrap());
    let (client, server) = tcp_pair();
    server
        .set_write_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let handshake = thread::spawn(move || {
        let mut client = cert.client(client, &[&TLS13]);
        client.flush().unwrap();
        client.sock
    });
    let mut t = Transport::tls(server, config).unwrap();
    let mut client = handshake.join().unwrap();
    // The client does not read, so this times out once the buffers are full.
    while t.tcp().end_reason().is_none() {
        t.write_all(&[0; 16384]).unwrap();
    }
    assert_eq!(t.tcp().end_reason(), Some("timeout"));

    // Now it does.
    let client = thread::spawn(move || io::copy(&mut client, &mut io::sink()));
    let error = t.write(&[0; 16384]).unwrap_err();
    assert_eq!(error.to_string(), "ended by the server: timeout");
    // The connection is over for the client, too, although `t` is still there.
    client.join().unwrap().unwrap();
}

#[test]
fn a_failed_handshake_is_an_error() {
    let cert = TestCert::new();
    let config = Arc::new(build_tls_config(cert.cert.path(), cert.key.path(), false).unwrap());
    let error = |sent: &[u8]| {
        let (mut client, server) = tcp_pair();
        client.write_all(sent).unwrap();
        drop(client);
        Transport::tls(server, config.clone()).err().unwrap().kind()
    };
    assert_eq!(error(b"GET / HTTP/1.1\r\n\r\n"), ErrorKind::InvalidData);
    // The client left without a word.
    assert_eq!(error(b""), ErrorKind::UnexpectedEof);
}
