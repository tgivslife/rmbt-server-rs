// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

mod address_limit;
mod connection;

use std::io::{ErrorKind, Read, Write};
use std::iter;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rmbt_server::config::Config;
use rmbt_server::config::constants::GREETING;
use rmbt_server::server::Server;
use rustls::version::TLS13;
use socket2::{Domain, Socket, Type};
use tungstenite::protocol::frame::Frame;
use tungstenite::protocol::frame::coding::{Data, OpCode};
use tungstenite::{Error, Message};

use crate::support::client::Client;
use crate::support::net::{Collector, TempFile, TestCert, connect, next_event};
use crate::support::{make_test_token, now_secs};

// ── A running server ────────────────────────────────────────────────────────────

const UUID: &str = "8723358c-2037-4029-a70c-91e5d9d35cf3";

/// A server in this process, as signals cannot be sent on every system.
struct Running {
    tcp: SocketAddr,
    tls: SocketAddr,
    cert: TestCert,
    events: Collector,
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

impl Running {
    fn start(config: &Config) -> Self {
        let cert = TestCert::new();
        let keys = TempFile::new("secret label\n");
        let config = Config {
            cert_path: Some(cert.cert.path().to_string()),
            key_path: Some(cert.key.path().to_string()),
            secret_key_path: keys.path().to_string(),
            ..config.clone()
        };
        let (sink, events) = Collector::new();
        let any = ["127.0.0.1:0".parse().unwrap()];
        let server = Server::new(config, &any, &any, Some(Arc::new(sink))).unwrap();
        Self {
            tcp: server.listeners.tcp[0].local_addr().unwrap(),
            tls: server.listeners.tls[0].local_addr().unwrap(),
            cert,
            events,
            stop: server.shutdown_signal(),
            thread: thread::spawn(move || server.run().unwrap()),
        }
    }

    /// The end reasons in the next `count` `close` events, sorted.
    fn ends(&self, count: usize) -> Vec<String> {
        let mut ends: Vec<_> = std::iter::repeat_with(|| next_event(&self.events))
            .filter(|(id, _)| id == "close")
            .map(|(_, event)| event["end"].as_str().unwrap().to_string())
            .take(count)
            .collect();
        ends.sort();
        ends
    }

    fn stop(&self) -> Instant {
        self.stop.store(true, Ordering::Relaxed);
        Instant::now()
    }
}

fn workers(num_workers: usize) -> Config {
    Config {
        num_workers,
        ..Config::default()
    }
}

/// Log in with a token that is valid `early` seconds from now.
fn log_in<S: Read + Write>(mut c: Client<S>, early: u64) -> Client<S> {
    let ip = "127.0.0.1".parse().unwrap();
    let start = now_secs() + early as i64;
    assert_eq!(c.line(), GREETING);
    assert_eq!(c.line(), "ACCEPT TOKEN QUIT\n");
    c.send(&format!(
        "TOKEN {}",
        make_test_token("secret", UUID, start, ip)
    ));
    if early == 0 {
        assert_eq!(c.line(), "OK\n");
        assert!(c.line().starts_with("CHUNKSIZE "));
        assert!(c.line().starts_with("ACCEPT GETCHUNKS "));
    }
    c
}

// ── Time limits ─────────────────────────────────────────────────────────────────

/// Send `first`, then a byte every 100 ms, until the server closes the connection. Returns how
/// long that took.
fn drip(mut s: TcpStream, first: &[u8]) -> Duration {
    let start = Instant::now();
    s.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    s.write_all(first).unwrap();
    while start.elapsed() < Duration::from_secs(5) {
        let closed = match s.read(&mut [0; 1024]) {
            Ok(n) => n == 0,
            Err(e) => !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
        };
        if closed || s.write_all(b"a").is_err() {
            break;
        }
    }
    start.elapsed()
}

#[test]
fn the_login_has_a_time_limit() {
    const UPGRADE: &str = "GET /rmbt HTTP/1.1\r\nUpgrade: RMBT\r\n\r\n";
    let server = Running::start(&Config {
        login_limit: Duration::from_secs(1),
        ..workers(8)
    });
    let websocket = "GET /rmbt HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: a\r\n\r\n";
    let clients = [
        (server.tcp, b"GET /rmbt HTTP/1.1\r\nX: ".to_vec()),
        (
            server.tcp,
            b"POST /ip HTTP/1.1\r\nContent-Length: 999\r\n\r\n".to_vec(),
        ),
        (server.tcp, format!("{UPGRADE}TOKEN ").into_bytes()),
        // A frame of 125 bytes.
        (
            server.tcp,
            [websocket.as_bytes(), &[0x81, 0xFD, 0, 0, 0, 0]].concat(),
        ),
        // The beginning of a TLS handshake.
        (server.tls, vec![0x16, 3, 1, 0x40, 0, 1]),
    ];
    // This one is in time, but has to wait for its token to become valid.
    let mut early = log_in(Client::connect(connect(server.tcp), false), 3);
    let count = clients.len();
    for client in clients.map(|(addr, first)| thread::spawn(move || drip(connect(addr), &first))) {
        let took = client.join().unwrap();
        assert!((950..2500).contains(&took.as_millis()), "{took:?}");
    }
    assert_eq!(server.ends(count), vec!["timeout"; count]);

    assert_eq!(early.line(), "OK\n");
    assert!(early.line().starts_with("CHUNKSIZE "));
    // The limit does not apply to what comes later.
    thread::sleep(Duration::from_millis(1500));
    assert!(early.line().starts_with("ACCEPT GETCHUNKS "));
    early.send("QUIT");
    assert_eq!(early.line(), "BYE\n");
    assert_eq!(server.ends(1), ["quit"]);
}

#[test]
fn an_upload_has_a_time_limit() {
    let server = Running::start(&Config {
        upload_limit: Duration::from_secs(1),
        ..workers(2)
    });
    let mut c = log_in(Client::connect(connect(server.tcp), false), 0);
    // Each upload has a limit of its own, and what is in between does not count.
    for command in ["PUT", "PUTNORESULT"] {
        c.send(command);
        assert_eq!(c.line(), "OK\n");
        thread::sleep(Duration::from_millis(600));
        c.send_chunk(4096, 0xFF);
        while !c.line().starts_with("ACCEPT ") {}
        thread::sleep(Duration::from_millis(1200));
    }

    c.send("PUTNORESULT");
    assert_eq!(c.line(), "OK\n");
    let start = Instant::now();
    let Client::Raw(c) = c else { unreachable!() };
    drip(c.into_inner(), &[0; 4096]);
    let took = start.elapsed();
    assert!((950..2500).contains(&took.as_millis()), "{took:?}");
    assert_eq!(server.ends(1), ["timeout"]);
}

/// Otherwise a few clients with a valid token could hold all workers for as long as they like.
#[test]
fn a_measurement_has_a_time_limit() {
    let server = Running::start(&Config {
        measurement_limit: Duration::from_secs(1),
        ..workers(8)
    });
    // This one is in time: the wait for its token does not count.
    let mut early = log_in(Client::connect(connect(server.tcp), false), 3);

    let start = Instant::now();
    let log_in = || log_in(Client::connect(connect(server.tcp), false), 0);
    let mut after_an_upload = log_in();
    after_an_upload.send("PUTNORESULT");
    assert_eq!(after_an_upload.line(), "OK\n");
    after_an_upload.send_chunk(4096, 0xFF);
    while !after_an_upload.line().starts_with("ACCEPT ") {}
    let upload = [&b"PUTNORESULT\n"[..], &[0xFF; 4096]].concat();
    let clients = [
        (log_in(), &b"HELLO\n"[..]),
        (log_in(), b"PING\nOK\n"),
        (after_an_upload, b"HELLO\n"),
        // One upload after the other: none of them starts the time again.
        (log_in(), &upload),
        // In the middle of an upload, which could take longer.
        (log_in(), b"PUT\n"),
        // In the middle of a download that the client hardly reads.
        (log_in(), b"GETTIME 1 4194304\n"),
    ];
    let count = clients.len();
    thread::scope(|scope| {
        for (client, text) in clients {
            let Client::Raw(client) = client else {
                unreachable!()
            };
            let mut s = client.into_inner();
            s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
            scope.spawn(move || {
                while start.elapsed() < Duration::from_secs(4) && s.write_all(text).is_ok() {
                    let _ = s.read(&mut [0; 1024]);
                    thread::sleep(Duration::from_millis(50));
                }
            });
        }
        let ends = server.ends(count);
        let took = start.elapsed();
        assert_eq!(ends, vec!["timeout"; count]);
        assert!((950..2500).contains(&took.as_millis()), "{took:?}");
    });

    for line in ["OK", "CHUNKSIZE ", "ACCEPT "] {
        assert!(early.line().starts_with(line));
    }
    early.send("QUIT");
    assert_eq!(early.line(), "BYE\n");
    assert_eq!(server.ends(1), ["quit"]);
}

/// Neither may the message with the last chunk go on for ever.
#[test]
fn an_upload_over_a_websocket_has_a_time_limit() {
    // The last chunk, or just a part of one, in a message that has more to come.
    for start in [&[0xFF; 4096][..], &[0xFF; 100]] {
        let server = Running::start(&Config {
            upload_limit: Duration::from_secs(1),
            ..workers(2)
        });
        let mut c = log_in(Client::connect(connect(server.tcp), true), 0);
        c.send("PUTNORESULT");
        assert_eq!(c.line(), "OK\n");
        let Client::WebSocket(mut c) = c else {
            unreachable!()
        };
        let mut send = |data: &[u8], kind| {
            let part = Frame::message(data.to_vec(), OpCode::Data(kind), false);
            c.send(Message::Frame(part))
        };
        send(start, Data::Binary).unwrap();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(4) && send(&[0; 10], Data::Continue).is_ok() {
            thread::sleep(Duration::from_millis(20));
        }
        let took = start.elapsed();
        assert!((950..2500).contains(&took.as_millis()), "{took:?}");
        assert_eq!(server.ends(1), ["timeout"]);
    }
}

/// Also if the client breaks the rules after the login: the server says goodbye and waits for the
/// answer, whatever else is still on its way.
#[test]
fn a_websocket_ends_cleanly_after_an_error() {
    let part = |size, kind, last| Frame::message(vec![b'x'; size], OpCode::Data(kind), last);
    let split = |size, count| -> Vec<Frame> {
        let kind = |i| if i == 0 { Data::Text } else { Data::Continue };
        (0..count)
            .map(|i| part(size, kind(i), i == count - 1))
            .collect()
    };
    let cases = [
        ("", split(1500, 1)),
        ("", split(200_000, 1)),
        ("", split(2_000_000, 1)),
        ("", split(131_000, 16)),
        ("", split(300, 100)),
        (
            "",
            vec![
                Frame::ping(vec![b'x'; 2000]),
                part(2_000_000, Data::Binary, true),
            ],
        ),
        // The command is refused, but the client sends its data anyway.
        ("PUT 100", vec![part(2_000_000, Data::Binary, true)]),
        // A message within another one.
        (
            "PUT",
            [split(4096, 2), split(100_000, 2)]
                .map(|mut parts| parts.remove(0))
                .into(),
        ),
    ];
    let server = Running::start(&workers(2));
    for _ in 0..5 {
        for (case, (command, frames)) in cases.iter().enumerate() {
            let mut c = log_in(Client::connect(connect(server.tcp), true), 0);
            if !command.is_empty() {
                c.send(command);
            }
            let Client::WebSocket(mut c) = c else {
                unreachable!()
            };
            let start = Instant::now();
            for frame in frames {
                c.send(Message::Frame(frame.clone())).unwrap();
            }
            let end = iter::repeat_with(|| c.read()).find_map(Result::err);
            assert!(
                matches!(end, Some(Error::ConnectionClosed)),
                "{case}: {end:?}"
            );
            assert!(start.elapsed() < Duration::from_millis(500), "{case}");
            assert_eq!(server.ends(1), ["error"], "{case}");
        }
    }
}

/// After the login, nothing else ends a client that keeps its connection open and does nothing.
#[test]
fn a_silent_client_is_ended() {
    let server = Running::start(&Config {
        socket_timeout: Duration::from_secs(1),
        ..workers(2)
    });
    let client = || log_in(Client::connect(connect(server.tcp), false), 0);
    let start = Instant::now();
    // One sends no command, the other does not read its download.
    let _silent = client();
    let mut stalled = client();
    stalled.send("GETTIME 30");
    assert_eq!(server.ends(1), ["timeout"]);
    let took = start.elapsed();
    assert!((950..2500).contains(&took.as_millis()), "{took:?}");
    // The download may take longer: on Linux, the limit starts again as long as the system still
    // takes a part of the data.
    assert_eq!(server.ends(1), ["timeout"]);
}

/// Not on Windows, which ignores the wish for a reset once the connection was ended.
#[cfg(not(windows))]
#[test]
fn a_timeout_drops_unsent_data() {
    let server = Running::start(&Config {
        measurement_limit: Duration::from_secs(1),
        ..workers(1)
    });
    let mut c = log_in(Client::connect(connect(server.tcp), false), 0);
    c.send("GETTIME 5 4194304");
    assert_eq!(server.ends(1), ["timeout"]);
    let Client::Raw(mut c) = c else {
        unreachable!()
    };
    let end = std::io::copy(&mut c, &mut std::io::sink());
    assert_eq!(end.unwrap_err().kind(), ErrorKind::ConnectionReset);
}

/// The goodbye has a time limit too, but still has to arrive after it. This client reads nothing
/// before the server has closed the connection. Windows would not take that much from the server.
#[cfg(not(windows))]
#[test]
fn a_late_client_still_gets_the_goodbye() {
    let server = Running::start(&workers(1));
    let mut c = log_in(Client::connect(connect(server.tcp), true), 0);
    for line in ["GETCHUNKS 100 4096", "OK", "QUIT"] {
        c.send(line);
    }
    assert_eq!(server.ends(1), ["quit"]);
    let Client::WebSocket(mut c) = c else {
        unreachable!()
    };
    let mut goodbye = iter::repeat_with(|| c.read().unwrap()).skip_while(|m| !m.is_close());
    assert!(goodbye.next().is_some());
}

// ── Limits for one address ──────────────────────────────────────────────────────

/// Ask for the version, from an address of this machine. `None` if the connection is refused.
fn version(server: SocketAddr, from: [u8; 4]) -> Option<String> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    socket.bind(&SocketAddr::from((from, 0)).into()).unwrap();
    socket.connect(&server.into()).unwrap();
    let mut s = TcpStream::from(socket);
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut answer = String::new();
    let sent = s.write_all(b"GET /version HTTP/1.1\r\n\r\n");
    match sent.and_then(|()| s.read_to_string(&mut answer)) {
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            panic!("neither answered nor refused")
        }
        _ => (!answer.is_empty()).then_some(answer),
    }
}

const THIS: [u8; 4] = [127, 0, 0, 1];
const OTHER: [u8; 4] = [127, 0, 0, 2];

#[test]
fn one_address_cannot_hold_all_workers() {
    let server = Running::start(&Config {
        logins_per_address: Some(3),
        ..workers(4)
    });
    let mut silent = vec![
        connect(server.tcp),
        connect(server.tls),
        connect(server.tcp),
    ];
    thread::sleep(Duration::from_millis(300));
    assert_eq!(version(server.tcp, THIS), None);
    let answer = version(server.tcp, OTHER).expect("the last worker is free");
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");

    // Each one that ends makes room for another.
    silent.pop();
    let until = Instant::now() + Duration::from_secs(5);
    while version(server.tcp, THIS).is_none() {
        assert!(Instant::now() < until, "still refused");
        thread::sleep(Duration::from_millis(20));
    }
}

/// They wait in the system, as nobody accepts them here.
#[test]
fn many_can_connect_at_the_same_moment() {
    let config = Config {
        check_token: false,
        ..workers(1)
    };
    let any = ["127.0.0.1:0".parse().unwrap()];
    let server = Server::new(config, &any, &[], None).unwrap();
    let addr = server.listeners.tcp[0].local_addr().unwrap();
    // Windows has 200 places at most.
    let clients: Vec<_> = (0..150)
        .map_while(|_| TcpStream::connect_timeout(&addr, Duration::from_millis(500)).ok())
        .collect();
    assert_eq!(clients.len(), 150);
}

/// They cannot send their token before a worker takes them, so they must not count like those that
/// have a worker and stay silent.
#[test]
fn many_of_one_address_can_wait_for_a_worker() {
    let server = Running::start(&Config {
        logins_per_address: Some(2),
        ..workers(2)
    });
    let measuring = [(); 2].map(|()| log_in(Client::connect(connect(server.tcp), false), 0));
    thread::scope(|scope| {
        let waiting = [(); 10].map(|()| scope.spawn(|| version(server.tcp, THIS)));
        thread::sleep(Duration::from_millis(300));
        assert!(waiting.iter().all(|w| !w.is_finished()));
        drop(measuring);
        for answer in waiting.map(|w| w.join().unwrap()) {
            assert!(answer.expect("refused").starts_with("HTTP/1.1 200 "));
        }
    });
}

#[test]
fn one_address_cannot_fill_the_queue() {
    let server = Running::start(&Config {
        logins_per_address: Some(2),
        ..workers(4)
    });
    let measuring = [(); 4].map(|()| log_in(Client::connect(connect(server.tcp), false), 0));
    // The queue has 32 places. Those that are measuring no longer take one.
    let silent: Vec<_> = (0..24).map(|_| connect(server.tcp)).collect();
    thread::sleep(Duration::from_millis(300));
    for s in &silent {
        s.set_nonblocking(true).unwrap();
        let nothing_yet = s.peek(&mut [0; 1]).expect_err("refused");
        assert_eq!(nothing_yet.kind(), ErrorKind::WouldBlock);
    }
    assert_eq!(version(server.tcp, THIS), None);
    thread::scope(|scope| {
        let other = scope.spawn(|| version(server.tcp, OTHER));
        thread::sleep(Duration::from_millis(300));
        assert!(!other.is_finished());
        // Two of the silent ones get a worker. The rest is closed, so that the other one does not
        // have to wait until their time is up.
        drop(measuring);
        let answer = other.join().unwrap().expect("refused");
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    });
}

#[test]
fn a_connection_no_longer_counts_after_its_token() {
    let server = Running::start(&Config {
        logins_per_address: Some(1),
        ..workers(4)
    });
    let raw = || Client::connect(connect(server.tcp), false);
    // The token of this one is not valid yet, so the server lets it wait.
    let _early = log_in(raw(), 15);
    while next_event(&server.events).0 != "auth" {}
    let _idle = log_in(raw(), 0);
    let answer = version(server.tcp, THIS).expect("nobody is without a login");
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
}

// ── Stopping ────────────────────────────────────────────────────────────────────

#[test]
fn connections_may_finish_after_a_stop() {
    let server = Running::start(&workers(1));
    let mut c = log_in(Client::connect(connect(server.tcp), false), 0);
    // This one waits behind the first, for the only worker.
    let mut next = connect(server.tcp);
    next.write_all(b"GET /version HTTP/1.1\r\n\r\n").unwrap();
    thread::sleep(Duration::from_millis(300));

    let stopped = server.stop();
    thread::sleep(Duration::from_millis(500));
    assert!(TcpStream::connect(server.tcp).is_err());
    assert!(TcpStream::connect(server.tls).is_err());
    c.send("PING");
    assert_eq!(c.line(), "PONG\n");
    c.send("OK");
    assert!(c.line().starts_with("TIME "));
    assert!(c.line().starts_with("ACCEPT GETCHUNKS "));
    assert!(!server.thread.is_finished());
    c.send("QUIT");
    assert_eq!(c.line(), "BYE\n");
    let mut answer = String::new();
    next.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");

    server.thread.join().unwrap();
    assert!(stopped.elapsed() < Duration::from_secs(7));
    let ends: Vec<_> = std::iter::repeat_with(|| next_event(&server.events))
        .filter(|(id, _)| id == "close")
        .map(|(_, event)| event["end"].clone())
        .take(2)
        .collect();
    assert_eq!(ends, ["quit", "version"]);
}

/// Whatever a worker is waiting for, it stops, and the connection gets its `close` event.
#[test]
fn connections_that_take_too_long_are_ended() {
    let server = Running::start(&workers(8));
    let raw = || Client::connect(connect(server.tcp), false);
    let tls = || {
        let tcp = connect(server.tls);
        Client::connect(server.cert.client(tcp, &[&TLS13]), false)
    };
    // One for each worker: three that send nothing after the login, ...
    let _idle = (
        log_in(raw(), 0),
        log_in(Client::connect(connect(server.tcp), true), 0),
        log_in(tls(), 0),
    );
    // ... two that do not read their download, one whose token is not valid yet, ...
    let mut downloads = (log_in(raw(), 0), log_in(tls(), 0));
    downloads.0.send("GETTIME 30");
    downloads.1.send("GETTIME 30");
    let _early = log_in(raw(), 19);
    // ... and two that do not even send a request.
    let _silent = (connect(server.tcp), connect(server.tls));
    thread::sleep(Duration::from_millis(500));
    // This one has to wait for a worker, and is not served any more.
    let mut waiting = connect(server.tcp);
    waiting.write_all(b"GET /version HTTP/1.1\r\n\r\n").unwrap();
    waiting
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    thread::sleep(Duration::from_millis(300));

    let stopped = server.stop();
    server.thread.join().unwrap();
    let took = stopped.elapsed();
    assert!(
        (Duration::from_secs(8)..Duration::from_millis(8800)).contains(&took),
        "{took:?}"
    );
    assert_eq!(waiting.read(&mut [0; 1]).unwrap_or(0), 0);

    let events: Vec<_> = std::iter::repeat_with(|| next_event(&server.events))
        .take(8 + 6 + 8)
        .collect();
    let count = |name| events.iter().filter(|(id, _)| id == name).count();
    assert_eq!([count("connect"), count("auth"), count("close")], [8, 6, 8]);
    for (_, event) in events.iter().filter(|(id, _)| id == "close") {
        assert_eq!(event["end"], "shutdown", "{event}");
    }
    let with_uuid =
        |(_, e): &&(String, serde_json::Value)| e["end"] == "shutdown" && e["uuid"] == UUID;
    assert_eq!(events.iter().filter(with_uuid).count(), 5);
}
