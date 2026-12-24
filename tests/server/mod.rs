// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rmbt_server::config::Config;
use rmbt_server::config::constants::GREETING;
use rmbt_server::server::{Server, anonymise_addr, catch_panic};
use rustls::version::TLS13;

use crate::support::client::Client;
use crate::support::net::{Collector, TempFile, TestCert, connect, next_event};
use crate::support::{make_test_token, now_secs};

#[test]
fn ipv4_drops_last_octet() {
    let addr: SocketAddr = "203.0.113.42:8080".parse().unwrap();
    assert_eq!(anonymise_addr(&addr), "203.0.113.*");
}

#[test]
fn ipv6_keeps_only_first_48_bits() {
    let addr: SocketAddr = "[2001:db8:85a3:8d3:1319:8a2e:370:7348]:443"
        .parse()
        .unwrap();
    assert_eq!(anonymise_addr(&addr), "2001:db8:85a3:*");
}
#[test]
fn a_panic_becomes_an_end_reason() {
    let mut commands = 0;
    assert_eq!(catch_panic(1, || "quit"), "quit");
    let reason = catch_panic(1, || {
        commands += 1;
        panic!("on purpose, for this test")
    });
    // What was counted until then is still there for the close event.
    assert_eq!((reason, commands), ("panic", 1));
}

// ── Stopping ────────────────────────────────────────────────────────────────────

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
    fn start(num_workers: usize) -> Self {
        let cert = TestCert::new();
        let keys = TempFile::new("secret label\n");
        let config = Config {
            cert_path: Some(cert.cert.path().to_string()),
            key_path: Some(cert.key.path().to_string()),
            secret_key_path: keys.path().to_string(),
            num_workers,
            ..Config::default()
        };
        let (sink, events) = Collector::new();
        let any = ["127.0.0.1:0".parse().unwrap()];
        let (server, tcp, tls) = Server::new(config, &any, &any, Some(Arc::new(sink))).unwrap();
        Self {
            tcp: tcp[0].local_addr().unwrap(),
            tls: tls[0].local_addr().unwrap(),
            cert,
            events,
            stop: server.shutdown_signal(),
            thread: thread::spawn(move || server.run(tcp, tls).unwrap()),
        }
    }

    fn stop(&self) -> Instant {
        self.stop.store(true, Ordering::Relaxed);
        Instant::now()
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

#[test]
fn connections_may_finish_after_a_stop() {
    let server = Running::start(1);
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
    let server = Running::start(8);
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
