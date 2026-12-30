use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::thread;

use rmbt_server::config::constants::{GREETING, MAX_CHUNK_SIZE, MAX_LINE_LENGTH};
use rmbt_server::http::{Upgrade, detect_and_upgrade};
use rmbt_server::stream::{Stream, Transport};
use tungstenite::protocol::Role;
use tungstenite::{Message, WebSocket};

use crate::support::net::{conn_info, serve, tcp_pair};

const RMBT_101: &str =
    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: RMBT\r\n\r\n";
/// The answer to the key of the example in RFC 6455, section 1.3.
const WEBSOCKET_101: &str = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                             Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

/// Upgrade a connection with `request` and check the answer. Returns both ends.
fn upgrade(request: &str, answer: &str) -> (TcpStream, Stream) {
    let (mut client, server) = tcp_pair();
    let served = thread::spawn(move || {
        detect_and_upgrade(Transport::plain(server), false, &[], &conn_info(None))
    });
    client.write_all(request.as_bytes()).unwrap();
    let mut got = vec![0u8; answer.len()];
    client.read_exact(&mut got).unwrap();
    assert_eq!(String::from_utf8(got).unwrap(), answer);
    match served.join().unwrap() {
        Ok(Upgrade::Rmbt(stream)) => (client, stream),
        _ => panic!("not upgraded"),
    }
}

#[test]
fn rmbt_continues_on_the_raw_connection() {
    // What the client sends right after the request belongs to the stream.
    let (mut client, mut s) = upgrade(
        "GET /rmbt HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: RMBT\r\n\r\nTOKEN x\n",
        RMBT_101,
    );
    assert_eq!(s.kind_name(), "raw");
    assert_eq!(s.read_line().unwrap(), "TOKEN x");
    s.write_line("OK\n").unwrap();
    let mut got = [0u8; 3];
    client.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"OK\n");
}

#[test]
fn websocket_continues_with_frames() {
    let request = "GET /rmbt HTTP/1.1\r\nupgrade: WebSocket\r\nsec-websocket-key:  dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    let (client, mut s) = upgrade(request, WEBSOCKET_101);
    assert_eq!(s.kind_name(), "websocket");
    let mut client = WebSocket::from_raw_socket(client, Role::Client, None);
    client.send(Message::text("TOKEN x\n")).unwrap();
    assert_eq!(s.read_line().unwrap(), "TOKEN x");
    s.write_line("OK\n").unwrap();
    assert_eq!(client.read().unwrap(), Message::text("OK\n"));
}

/// Before the login a WebSocket message may only be as long as a line, later as a chunk.
#[test]
fn websocket_messages_have_a_maximum_size() {
    let request = "GET /rmbt HTTP/1.1\r\nupgrade: WebSocket\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    let connect = || {
        let (client, stream) = upgrade(request, WEBSOCKET_101);
        (
            WebSocket::from_raw_socket(client, Role::Client, None),
            stream,
        )
    };

    let (mut client, mut s) = connect();
    client
        .send(Message::text("x".repeat(MAX_LINE_LENGTH)))
        .unwrap();
    assert_eq!(s.read_line().unwrap().len(), MAX_LINE_LENGTH);
    client
        .send(Message::text("x".repeat(MAX_LINE_LENGTH + 1)))
        .unwrap();
    assert!(s.read_line().is_err());

    // Refused because of the size it announces: the rest is not waited for.
    let (mut client, mut s) = connect();
    let head = [&[0x82, 0xFF][..], &(1u64 << 20).to_be_bytes()].concat();
    client.get_mut().write_all(&head).unwrap();
    client.get_mut().write_all(&[0; 4]).unwrap();
    let error = s.read_line().unwrap_err().to_string();
    assert!(error.contains("too long"), "{error}");

    let chunk = MAX_CHUNK_SIZE as usize;
    for (size, fits) in [(chunk, true), (chunk + 1, false)] {
        let (mut client, mut s) = connect();
        s.allow_chunks();
        let sent = thread::spawn(move || {
            let _ = client.send(Message::binary(vec![0; size]));
            client
        });
        assert_eq!(s.read_exact(&mut vec![0; chunk]).is_ok(), fits, "{size}");
        drop(s);
        sent.join().unwrap();
    }
    // A line is still a line.
    let (mut client, mut s) = connect();
    s.allow_chunks();
    client
        .send(Message::text("x".repeat(MAX_LINE_LENGTH + 1)))
        .unwrap();
    assert_eq!(s.read_line().unwrap_err().kind(), ErrorKind::InvalidData);
}

#[test]
fn hsts_is_part_of_every_answer_when_enabled() {
    for request in [
        "GET / HTTP/1.1\r\nUpgrade: RMBT\r\n\r\n",
        "GET / HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: a\r\n\r\n",
        "GET / HTTP/1.1\r\nUpgrade: websocket\r\n\r\n",
        "GET / HTTP/1.1\r\n\r\n",
        "HEAD / HTTP/1.1\r\n\r\n",
        "GET /version HTTP/1.1\r\n\r\n",
        "OPTIONS /ip HTTP/1.1\r\n\r\n",
    ] {
        let hsts = "\r\nStrict-Transport-Security: max-age=31536000\r\n";
        assert!(serve(request, true, &[]).0.contains(hsts), "{request}");
        assert!(
            !serve(request, false, &[])
                .0
                .contains("Strict-Transport-Security"),
            "{request}"
        );
    }
}

#[test]
fn a_request_without_upgrade_gets_426() {
    let (response, served) = serve("GET / HTTP/1.1\r\nHost: x\r\n\r\n", false, &[]);
    let body = format!("RMBT measurement server - {}", GREETING.trim());
    assert_eq!(
        response,
        format!(
            "HTTP/1.1 426 Upgrade Required\r\nConnection: close\r\nUpgrade: RMBT, websocket\r\n\
             Content-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    );
    assert_eq!(served.unwrap_err().kind(), ErrorKind::InvalidData);
}

#[test]
fn other_methods_get_405() {
    let (response, served) = serve("POST / HTTP/1.1\r\nUpgrade: RMBT\r\n\r\n", false, &[]);
    assert_eq!(
        response,
        "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    assert_eq!(served.unwrap_err().kind(), ErrorKind::InvalidData);
}

#[test]
fn a_websocket_request_needs_a_key() {
    let (response, served) = serve("GET / HTTP/1.1\r\nUpgrade: websocket\r\n\r\n", false, &[]);
    assert_eq!(
        response,
        "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Type: text/plain\r\n\
         Content-Length: 28\r\n\r\nSec-WebSocket-Key is missing"
    );
    assert_eq!(served.unwrap_err().kind(), ErrorKind::InvalidData);
}

#[test]
fn the_upgrade_header_tells_the_protocol() {
    let kind = |headers: &str| {
        let request = format!("GET / HTTP/1.1\r\n{headers}\r\nSec-WebSocket-Key: a\r\n\r\n");
        let (response, served) = serve(&request, false, &[]);
        (response[9..12].to_string(), served.unwrap_or_default())
    };
    for (headers, expected) in [
        ("Upgrade: RMBT", "raw"),
        ("Upgrade:RMBT", "raw"),
        ("UPGRADE: \t rmbt \t", "raw"),
        ("Upgrade:WebSocket", "websocket"),
        // A list has what the client likes best first.
        ("Upgrade: h2c, websocket", "websocket"),
        ("Upgrade: h2c\r\nUpgrade: RMBT/1.5", "raw"),
        ("Upgrade: RMBT, websocket", "raw"),
        ("Upgrade: websocket,RMBT", "websocket"),
    ] {
        assert_eq!(kind(headers), ("101".into(), expected.into()), "{headers}");
    }
    for headers in [
        "X-Note: no upgrade: rmbt",
        "X-Upgrade: websocket",
        "Upgrade: h2c",
        "Upgrade: websockets",
        "Upgrade:",
    ] {
        assert_eq!(kind(headers), ("426".into(), String::new()), "{headers}");
    }
}

#[test]
fn a_client_that_leaves_early_is_a_disconnect() {
    for request in ["", "GET / HTTP/1.1\r\nUpgrade: RM"] {
        let (response, served) = serve(request, false, &[]);
        assert_eq!(
            (response.as_str(), served.unwrap_err().kind()),
            ("", ErrorKind::UnexpectedEof)
        );
    }
}

#[test]
fn an_endless_request_is_refused() {
    let (mut client, server) = tcp_pair();
    let served = thread::spawn(move || {
        detect_and_upgrade(Transport::plain(server), false, &[], &conn_info(None))
            .err()
            .map(|e| e.kind())
    });
    // The server stops reading after 8 KiB, so the rest may fail to be sent.
    let _ = client.write_all(format!("GET / HTTP/1.1\r\nX: {}", "x".repeat(9000)).as_bytes());
    assert_eq!(served.join().unwrap(), Some(ErrorKind::InvalidData));
}
