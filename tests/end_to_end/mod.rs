//! The real program, started with command-line options and used over the network.

mod events;
mod logger;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener};
use std::time::Duration;

use log::LevelFilter;
use rmbt_server::config::constants::GREETING;
use rmbt_server::http::version;
use rustls::version::{TLS12, TLS13};
use tungstenite::{Error, Message, WebSocket};

use crate::support::client::Client;
use crate::support::net::{Collector, TempFile, TestCert, connect, next_event};
use crate::support::program::{Program, free_addr, run};
use crate::support::{make_test_token, now_secs};

const UUID: &str = "8723358c-2037-4029-a70c-91e5d9d35cf3";
const ACCEPT: &str = "ACCEPT GETCHUNKS GETTIME PUT PUTNORESULT PING QUIT\n";
const UPGRADE: &str = "GET /rmbt HTTP/1.1\r\nUpgrade: RMBT\r\n\r\n";

fn token() -> String {
    make_test_token("new-secret", UUID, now_secs(), "127.0.0.1".parse().unwrap())
}

/// A short measurement: one ping, 8 KiB down and 8 KiB up.
fn measure<S: Read + Write>(c: &mut Client<S>, token: &str) {
    let expect_time = |line: String| assert!(line.starts_with("TIME "), "{line}");
    assert_eq!(c.line(), GREETING);
    assert_eq!(c.line(), "ACCEPT TOKEN QUIT\n");
    c.send(&format!("TOKEN {token}"));
    assert_eq!(c.line(), "OK\n");
    assert_eq!(c.line(), "CHUNKSIZE 4096 4096 4194304\n");

    assert_eq!(c.line(), ACCEPT);
    c.send("PING");
    assert_eq!(c.line(), "PONG\n");
    c.send("OK");
    expect_time(c.line());

    assert_eq!(c.line(), ACCEPT);
    c.send("GETCHUNKS 2");
    assert_eq!(c.chunk(4096)[4095], 0x00);
    assert_eq!(c.chunk(4096)[4095], 0xFF);
    c.send("OK");
    expect_time(c.line());

    assert_eq!(c.line(), ACCEPT);
    c.send("PUTNORESULT");
    assert_eq!(c.line(), "OK\n");
    c.send_chunk(4096, 0x00);
    c.send_chunk(4096, 0xFF);
    expect_time(c.line());

    assert_eq!(c.line(), ACCEPT);
    c.send("QUIT");
    assert_eq!(c.line(), "BYE\n");
}

/// Send `request` over a plain connection, then nothing more, and return the answer.
fn request(addr: SocketAddr, request: &str) -> String {
    let mut s = connect(addr);
    s.write_all(request.as_bytes()).unwrap();
    let _ = s.shutdown(Shutdown::Write);
    let mut answer = Vec::new();
    let _ = s.read_to_end(&mut answer);
    String::from_utf8_lossy(&answer).into_owned()
}

// ── Measurements ────────────────────────────────────────────────────────────────

#[test]
fn a_measurement_over_tcp_and_tls() {
    let p = Program::start(&[]);
    for over_websocket in [false, true] {
        measure(
            &mut Client::connect(connect(p.tcp), over_websocket),
            &token(),
        );
        for version in [&TLS12, &TLS13] {
            measure(
                &mut Client::connect(p.cert.client(connect(p.tls), &[version]), over_websocket),
                &token(),
            );
        }
    }
}

/// Small chunks go out several at a time, large ones in parts.
#[test]
fn downloads_over_tls_arrive_whole() {
    let p = Program::start(&["--no-token-check"]);
    for over_websocket in [false, true] {
        for version in [&TLS12, &TLS13] {
            let tls = p.cert.client(connect(p.tls), &[version]);
            let mut c = Client::connect(tls, over_websocket);
            assert_eq!(c.line(), GREETING);
            assert_eq!(c.line(), "ACCEPT TOKEN QUIT\n");
            c.send("TOKEN x");
            assert_eq!(c.line(), "OK\n");
            assert_eq!(c.line(), "CHUNKSIZE 4096 4096 4194304\n");
            for (count, size) in [(100, 4096), (10, 40_000), (3, 4_194_304)] {
                assert_eq!(c.line(), ACCEPT);
                c.send(&format!("GETCHUNKS {count} {size}"));
                for n in 1..=count {
                    let last = if n == count { 0xFF } else { 0x00 };
                    assert_eq!(c.chunk(size)[size - 1], last, "chunk {n} of {size}");
                }
                c.send("OK");
                assert!(c.line().starts_with("TIME "));
            }
        }
    }
}

#[test]
fn several_clients_at_once() {
    let p = Program::start(&[]);
    // All four workers are in use before the first client goes on.
    let mut clients: Vec<_> = (0..4)
        .map(|_| Client::connect(connect(p.tcp), false))
        .collect();
    for c in &mut clients {
        measure(c, &token());
    }
}

#[test]
fn without_token_check_no_key_file_is_needed() {
    let mut p = Program::start(&["--no-token-check", "-S", "no-such.key"]);
    assert!(p.logged("no secret keys loaded"));
    measure(&mut Client::connect(connect(p.tcp), false), "anything");
}

/// Messages may only be that large in an upload.
#[test]
fn the_largest_chunk_goes_over_a_websocket() {
    let p = Program::start(&[]);
    let mut c = Client::connect(connect(p.tcp), true);
    assert_eq!(c.line(), GREETING);
    assert_eq!(c.line(), "ACCEPT TOKEN QUIT\n");
    c.send(&format!("TOKEN {}", token()));
    assert_eq!(c.line(), "OK\n");
    assert_eq!(c.line(), "CHUNKSIZE 4096 4096 4194304\n");
    assert_eq!(c.line(), ACCEPT);
    c.send("PUTNORESULT 4194304");
    assert_eq!(c.line(), "OK\n");
    c.send_chunk(4_194_304, 0x00);
    c.send_chunk(4_194_304, 0xFF);
    assert!(c.line().starts_with("TIME "));
    assert_eq!(c.line(), ACCEPT);
}

/// The server only needs the last byte of a chunk, so it does not keep the others.
#[test]
#[cfg(target_os = "linux")]
fn uploads_with_large_chunks_need_little_memory() {
    const SIZE: usize = 4_194_304;
    const CLIENTS: usize = 10;
    for over_websocket in [false, true] {
        let p = Program::start(&["--no-token-check", "-t", "10", "--logins-per-address", "0"]);
        let mut clients: Vec<_> = (0..CLIENTS)
            .map(|_| {
                let mut c = Client::connect(connect(p.tcp), over_websocket);
                for _ in 0..2 {
                    c.line();
                }
                c.send(&format!("TOKEN {UUID}_1_x"));
                for _ in 0..3 {
                    c.line();
                }
                c
            })
            .collect();
        let before = p.peak_memory();
        // All of them are in the middle of a chunk at the same time.
        for c in &mut clients {
            c.send(&format!("PUTNORESULT {SIZE}"));
            assert_eq!(c.line(), "OK\n");
            c.send_data(&vec![0x55; SIZE - 1]);
        }
        for c in &mut clients {
            c.send_data(&[0xFF]);
            assert!(c.line().starts_with("TIME "));
        }
        let grown = (p.peak_memory() - before) / 1024;
        assert!(grown < 10, "{grown} MiB, WebSocket: {over_websocket}");
    }
}

const GET_VERSION: &str = "GET /version HTTP/1.1\r\n\r\n";

// ── The end of a connection ─────────────────────────────────────────────────────

/// Without TLS's own closing message the client would get an error at the end.
#[test]
fn every_tls_connection_ends_with_a_goodbye() {
    let p = Program::start(&[]);
    for (sent, last) in [
        (GET_VERSION.to_string(), "}"),
        ("GET / HTTP/1.1\r\n\r\n".to_string(), GREETING.trim_end()),
        ("POST / HTTP/1.1\r\n\r\n".to_string(), "\r\n\r\n"),
        (
            "GET / HTTP/1.1\r\nUpgrade: websocket\r\n\r\n".to_string(),
            "is missing",
        ),
        (format!("{UPGRADE}QUIT\n"), "BYE\n"),
        (format!("{UPGRADE}TOKEN garbage\n"), "ERR\n"),
        (format!("{UPGRADE}TOKEN {}\nQUIT\n", token()), "BYE\n"),
    ] {
        for version in [&TLS12, &TLS13] {
            let mut client = p.cert.client(connect(p.tls), &[version]);
            client.write_all(sent.as_bytes()).unwrap();
            let mut answer = String::new();
            let end = client.read_to_string(&mut answer);
            assert!(end.is_ok(), "{sent}: {end:?}");
            assert!(answer.ends_with(last), "{sent}: {answer}");
        }
    }
}

/// Log in, quit, and return the WebSocket after `BYE`.
fn quit_websocket<S: Read + Write>(stream: S) -> WebSocket<S> {
    let mut client = Client::connect(stream, true);
    client.send(&format!("TOKEN {}", token()));
    while client.line() != ACCEPT {}
    client.send("QUIT");
    assert_eq!(client.line(), "BYE\n");
    match client {
        Client::WebSocket(socket) => *socket,
        Client::Raw(_) => unreachable!(),
    }
}

#[test]
fn a_websocket_client_sees_a_regular_end() {
    fn check<S: Read + Write>(mut socket: WebSocket<S>) {
        let end = socket.read();
        assert!(matches!(end, Ok(Message::Close(Some(_)))), "{end:?}");
        let end = socket.read();
        assert!(matches!(end, Err(Error::ConnectionClosed)), "{end:?}");
    }
    let p = Program::start(&[]);
    check(quit_websocket(connect(p.tcp)));
    check(quit_websocket(p.cert.client(connect(p.tls), &[&TLS13])));
}

/// Firefox reports an error if TLS ends before it has answered the closing message.
#[test]
fn tls_ends_after_the_websocket() {
    let p = Program::start(&[]);
    let mut socket = quit_websocket(p.cert.client(connect(p.tls), &[&TLS13]));
    assert!(matches!(socket.read(), Ok(Message::Close(Some(_)))));
    let tls = socket.get_mut();
    let limit = tls.sock.read_timeout().unwrap();
    let short = Some(Duration::from_millis(200));
    tls.sock.set_read_timeout(short).unwrap();
    let early = tls.read(&mut [0]);
    assert!(early.is_err(), "{early:?}");
    tls.sock.set_read_timeout(limit).unwrap();
    // This sends the answer.
    assert!(matches!(socket.read(), Err(Error::ConnectionClosed)));
}

/// The worker waits a second for the answer, but not for a client without a valid token: it could
/// hold workers that way.
#[test]
fn only_a_client_with_a_token_is_waited_for() {
    let (_, collector) = Collector::new();
    let p = Program::start(&["--syslog", &collector.addr()]);
    let next_close = || {
        std::iter::repeat_with(|| next_event(&collector))
            .find_map(|(id, event)| (id == "close").then_some(event))
            .unwrap()
    };

    let _silent = quit_websocket(connect(p.tcp));
    let event = next_close();
    // Not `timeout`: that is not why it ended.
    assert_eq!(event["end"], "quit");
    let time = event["duration_ms"].as_f64().unwrap();
    assert!((900.0..3000.0).contains(&time), "{event}");

    for (line, end) in [("QUIT", "quit"), ("TOKEN garbage", "auth_failed")] {
        let mut silent = Client::connect(connect(p.tcp), true);
        silent.send(line);
        let event = next_close();
        assert_eq!(event["end"], end);
        assert!(event["duration_ms"].as_f64() < Some(900.0), "{event}");
    }
}

// ── Workers and addresses ───────────────────────────────────────────────────────

#[test]
fn a_free_worker_takes_the_next_connection() {
    let p = Program::start(&["-t", "2"]);
    let mut first = Client::connect(connect(p.tcp), false);
    assert_eq!(first.line(), GREETING);
    // One worker is busy, so the other one has to serve all of these.
    for _ in 0..5 {
        assert!(request(p.tcp, GET_VERSION).starts_with("HTTP/1.1 200 "));
    }
}

/// Many systems start programs with a low limit that they may raise themselves.
#[cfg(target_os = "linux")]
#[test]
fn the_limit_for_open_files_is_raised() {
    let mut p = Program::start_with_open_files("-S -n 40", &[]);
    let (now, highest) = p.open_files();
    assert_eq!(now, highest);
    assert!(now > 40);
    assert!(!p.log().iter().any(|line| line.contains("open files")));
}

/// 4 workers, 32 places in the queue and 20 for everything else.
#[cfg(target_os = "linux")]
#[test]
fn too_low_a_limit_for_open_files_is_only_a_warning() {
    let warnings = |limit| {
        let mut p = Program::start_with_open_files(limit, &[]);
        assert!(request(p.tcp, GET_VERSION).starts_with("HTTP/1.1 200 "));
        let lines = p.log().iter().filter(|line| line.contains("open files"));
        lines.cloned().collect::<Vec<_>>()
    };
    assert_eq!(warnings("-n 56"), [""; 0]);
    let [warning] = &warnings("-n 55")[..] else {
        panic!("not one warning")
    };
    let text = "[WARN ] only 55 open files are allowed, but up to 56 are needed: ";
    assert!(warning.contains(text), "{warning}");
}

/// Whoever is waiting by then does not need another client to come before the server notices.
#[cfg(unix)]
#[test]
fn a_server_out_of_open_files_goes_on_later() {
    let mut p = Program::start_with_open_files("-n 20", &[]);
    let silent: Vec<_> = (0..25).map(|_| connect(p.tcp)).collect();
    let mut waiting = connect(p.tcp);
    waiting.write_all(GET_VERSION.as_bytes()).unwrap();
    assert!(p.logged("accept error: "));
    // It keeps trying, but says so only once.
    std::thread::sleep(std::time::Duration::from_millis(500));
    let errors = p.log().iter().filter(|l| l.contains("accept error"));
    assert_eq!(errors.count(), 1);

    drop(silent);
    let mut answer = String::new();
    waiting.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
}

/// The only worker is free again at once. The client gets the answer even if it reads it later, and a
/// regular end: after a reset, Windows would have thrown the answer away.
#[test]
fn a_tls_client_on_the_plain_port_is_refused_at_once() {
    let mut p = Program::start(&["-t", "1"]);
    let mut tls = connect(p.tcp);
    let mut hello = [0; 1900];
    hello[..3].copy_from_slice(b"\x16\x03\x01");
    hello[3..5].copy_from_slice(&1895_u16.to_be_bytes());
    tls.write_all(&hello).unwrap();
    assert!(request(p.tcp, GET_VERSION).starts_with("HTTP/1.1 200 "));
    assert!(p.logged("[conn 1] upgrade failed: this is TLS, not HTTP"));

    let mut answer = String::new();
    tls.read_to_string(&mut answer).unwrap();
    assert!(
        answer.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "{answer}"
    );
}

#[test]
fn a_full_queue_refuses_connections() {
    let (_, collector) = Collector::new();
    let mut p = Program::start(&["-t", "1", "-log", "info", "--syslog", &collector.addr()]);
    let mut first = Client::connect(connect(p.tcp), false);
    assert_eq!(first.line(), GREETING);

    let mut waiting: Vec<_> = (0..8).map(|_| connect(p.tcp)).collect();
    for _ in 0..4 {
        // Nothing is sent back, not even an error: the connection is closed.
        assert_eq!(connect(p.tcp).read(&mut [0; 1]).unwrap_or(0), 0);
    }
    // Only the first one has a line of its own.
    assert!(p.logged("[conn 10] all workers busy — dropping connection from 127.0.0.*"));
    let more = "[WARN ] all workers busy — dropped 3 more connection(s)";
    assert!(p.logged(more) || p.logged(more)); // up to 10 s
    let lines = p.log().iter().filter(|line| line.contains("busy"));
    assert_eq!(lines.count(), 2);
    // But each one has an event.
    for id in 10..14 {
        assert_eq!(next_refused(&collector), (id.into(), "busy".into()));
    }

    // The others get their turn, in the order they came.
    drop(first);
    for (i, s) in waiting.iter_mut().enumerate() {
        s.write_all(GET_VERSION.as_bytes()).unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
        assert!(p.logged(&format!("[conn {}] version ", i + 2)));
    }
}

#[test]
fn an_address_with_too_many_connections_is_logged_once() {
    let logins: &[&str] = &["--logins-per-address", "2"];
    // Of the second program all 4 workers are busy, and 24 of the 32 places in its queue.
    for (extra, busy, waiting, reason) in [
        (logins, 2, 0, "2 have not logged in yet"),
        (&[], 4, 24, "24 are waiting for a worker"),
    ] {
        let (_, collector) = Collector::new();
        let mut p = Program::start(&[extra, &["--syslog", &collector.addr()]].concat());
        let mut open: Vec<_> = (0..busy).map(|_| connect(p.tcp)).collect();
        for id in 1..=busy {
            assert!(p.logged(&format!("[conn {id}] connection from")));
        }
        open.extend((0..waiting).map(|_| connect(p.tcp)));
        for id in (busy + waiting + 1..).take(3) {
            assert_eq!(connect(p.tcp).read(&mut [0; 1]).unwrap_or(0), 0);
            let refused = (id.into(), "address_limit".into());
            assert_eq!(next_refused(&collector), refused);
        }
        // Whatever the log has about them comes before this line.
        drop(open.remove(0));
        assert!(p.logged("[conn 1] closing connection"));
        let refusing = p.log().iter().filter(|line| line.contains("refusing"));
        let refusing: Vec<_> = refusing.collect();
        assert_eq!(refusing.len(), 1, "{refusing:?}");
        let text = format!("[WARN ] refusing connections from 127.0.0.*: {reason}");
        assert!(refusing[0].ends_with(&text), "{refusing:?}");
    }
}

/// The number and the reason of the next `refused` event.
fn next_refused(collector: &Collector) -> (serde_json::Value, serde_json::Value) {
    std::iter::repeat_with(|| next_event(collector))
        .find(|(id, _)| id == "refused")
        .map(|(_, mut event)| (event["conn"].take(), event["reason"].take()))
        .unwrap()
}

#[test]
fn connection_ids_count_all_connections() {
    let (_, collector) = Collector::new();
    let p = Program::start(&["--syslog", &collector.addr()]);
    assert_eq!(next_event(&collector).0, "lifecycle");
    // More than there are workers, so some of them serve a second one.
    for id in 1..=9 {
        request(p.tcp, GET_VERSION);
        for name in ["connect", "close"] {
            let (msgid, event) = next_event(&collector);
            assert_eq!((msgid.as_str(), &event["conn"]), (name, &id.into()));
        }
    }
}

// ── Listening on all addresses ──────────────────────────────────────────────────
// Only the last one is for Windows, too: its firewall would ask about the others.

/// What `/version` answers on `port` over IPv4 and, if this system has it, over IPv6.
#[cfg(unix)]
fn answers_on(port: u16) -> bool {
    let mut local = vec!["127.0.0.1"];
    if TcpListener::bind("[::1]:0").is_ok() {
        local.push("::1");
    }
    local.iter().all(|ip| {
        let addr = SocketAddr::new(ip.parse().unwrap(), port);
        request(addr, "GET /version HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 200 ")
    })
}

/// `[::]` leaves the IPv4 clients to the other address, whether that is all of IPv4 or only one.
#[cfg(unix)]
#[test]
fn both_families_share_a_port() {
    for order in [
        ["[::]", "0.0.0.0"],
        ["0.0.0.0", "[::]"],
        ["[::]", "127.0.0.1"],
        ["127.0.0.1", "[::]"],
    ] {
        let port = free_addr().port();
        let [first, second] = order.map(|ip| format!("{ip}:{port}"));
        for options in [["-l", "-l"], ["-L", "-L"], ["-l", "-L"]] {
            let mut p = Program::start(&[options[0], &first, options[1], &second]);
            assert!(p.logged("ready for connections (4 listener(s))"));
            let only_tcp = options == ["-l", "-l"];
            assert!(!only_tcp || answers_on(port), "{order:?}");
        }
    }
}

#[cfg(unix)]
#[test]
fn one_address_takes_both_families() {
    for (extra, client) in [(None, "127.0.0.*"), (Some("--log-full-ip"), "127.0.0.1")] {
        let (_, collector) = Collector::new();
        let port = free_addr().port();
        let (all, syslog) = (format!("[::]:{port}"), collector.addr());
        let mut args = vec!["-l", &all, "--syslog", &syslog];
        args.extend(extra);
        let mut p = Program::start(&args);
        assert_eq!(next_event(&collector).0, "lifecycle");

        let mut c = Client::connect(connect(([127, 0, 0, 1], port).into()), false);
        measure(&mut c, &token());
        assert_eq!(next_event(&collector).1["client"], client);
        assert!(p.logged(&format!("connection from {client}")));
        assert!(answers_on(port));
    }
}

/// Without a setting of its own, the system decides whether an IPv6 socket takes IPv4, and Windows
/// says no. This address needs it just as `[::]` does, but only this machine can reach it.
#[test]
fn ipv6_takes_ipv4_on_every_system() {
    let port = free_addr().port();
    let _p = Program::start(&["-l", &format!("[::ffff:127.0.0.1]:{port}")]);
    let answer = request(([127, 0, 0, 1], port).into(), GET_VERSION);
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
}

// ── HTTP ────────────────────────────────────────────────────────────────────────

#[test]
fn hsts_is_sent_over_tls_only() {
    let p = Program::start(&["--hsts"]);
    let get_version = "GET /version HTTP/1.1\r\n\r\n";
    let plain = request(p.tcp, get_version);
    assert!(
        plain.ends_with(&version::body()) && !plain.contains("Strict-Transport-Security"),
        "{plain}"
    );

    let mut tls = p.cert.client(connect(p.tls), &[&TLS13]);
    tls.write_all(get_version.as_bytes()).unwrap();
    let mut answer = String::new();
    tls.read_to_string(&mut answer).unwrap();
    assert!(
        answer.ends_with(&version::body()) && answer.contains("Strict-Transport-Security"),
        "{answer}"
    );
}

// ── Startup and shutdown ────────────────────────────────────────────────────────

fn help() -> String {
    String::from_utf8(run(&["--help"]).stdout).unwrap()
}

#[test]
fn the_help_has_all_log_levels() {
    let all: Vec<_> = LevelFilter::iter()
        .map(|level| level.as_str().to_lowercase())
        .collect();
    let (last, others) = all.split_last().unwrap();
    let levels = format!("{} or {last}. Default: off.", others.join(", "));
    let help = help();
    let line = help.lines().find(|line| line.contains("-log LEVEL"));
    assert!(line.unwrap().ends_with(&levels), "{line:?}");
}

/// Many terminals are 80 characters wide. In a Windows console, an empty line follows one that is
/// just as wide. How wide a tab is depends on the terminal.
#[test]
fn the_help_fits_into_a_terminal() {
    for line in help().lines() {
        assert!(line.chars().count() < 80, "{line}");
        assert!(!line.contains('\t'), "{line}");
    }
}

#[test]
fn a_server_that_cannot_start_says_why() {
    let keys = TempFile::new("some-secret\n");
    let short = TempFile::new("my secret passphrase\n");
    let bad = TempFile::new("not a certificate\n");
    let made = TestCert::new();
    let (cert, key) = (made.cert.path(), made.key.path());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = &listener.local_addr().unwrap().to_string();
    // An address the system refuses to send to.
    let syslog = if cfg!(windows) {
        "0.0.0.0"
    } else {
        "255.255.255.255"
    };
    // With these alone the server starts.
    let tcp = ["-S", keys.path(), "-l", "127.0.0.1:0"];
    for (args, message) in [
        (
            vec!["-S", "no-such.key"],
            "failed to load secret keys: cannot open secret key file 'no-such.key': ",
        ),
        (
            vec!["-S", short.path(), "-l", "127.0.0.1:0"],
            "failed to load secret keys: secret key file '",
        ),
        (vec!["-S", keys.path()], "nothing to listen on: "),
        (vec!["-S", keys.path(), "-l", taken], "TCP bind on "),
        (
            vec!["-S", keys.path(), "-c", cert, "-k", key, "-L", taken],
            "TLS bind on ",
        ),
        (
            [&tcp[..], &["-c", bad.path(), "-k", key]].concat(),
            "no certificates found in ",
        ),
        ([&tcp[..], &["-c", cert]].concat(), "-c also needs -k"),
        ([&tcp[..], &["--syslog", syslog]].concat(), "syslog target "),
        (
            [&tcp[..], &["-t", "0"]].concat(),
            "invalid number of worker threads: '0'",
        ),
        (vec!["--v2only"], "unknown option '--v2only', see --help"),
    ] {
        let without_log = run(&args);
        assert_eq!(without_log.status.code(), Some(1), "{args:?}");
        let text = String::from_utf8_lossy(&without_log.stderr);
        assert!(text.starts_with(&format!("error: {message}")), "{text}");
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(without_log.stdout.is_empty(), "{args:?}");

        let with_log = run(&[&args[..], &["-log", "info"]].concat());
        assert_eq!(with_log.status.code(), Some(1), "{args:?}");
        let text = String::from_utf8_lossy(&with_log.stderr);
        assert_eq!(text.matches(message).count(), 1, "{text}");
    }
}

#[cfg(unix)]
#[test]
fn ctrl_c_and_sigterm_stop_the_server() {
    for signal in ["INT", "TERM"] {
        let mut p = Program::start(&[]);
        p.signal(signal);
        assert_eq!(p.ended().code(), Some(0), "{signal}");
        assert!(p.logged("shutdown signal received") && p.logged("server stopped"));
        assert!(!p.logged("waiting up to"), "nobody was connected");
    }
}

#[cfg(unix)]
#[test]
fn a_second_signal_ends_the_server_at_once() {
    for (first, second, code) in [("TERM", "TERM", 143), ("TERM", "INT", 130)] {
        let mut p = Program::start(&[]);
        let mut c = Client::connect(connect(p.tcp), false);
        assert_eq!(c.line(), GREETING);
        p.signal(first);
        assert!(p.logged("waiting up to 8 s for 1 open connection(s)"));
        p.signal(second);
        assert_eq!(p.ended().code(), Some(code));
        assert!(!p.logged("server stopped"));
    }
}

/// The time limits still count then. Otherwise a client that has quit, but does not answer the
/// closing message, would hold up the stop until the 8 s are over.
#[cfg(unix)]
#[test]
fn a_client_that_has_quit_does_not_hold_up_the_stop() {
    let mut p = Program::start(&[]);
    let _silent = quit_websocket(connect(p.tcp));
    p.signal("TERM");
    assert!(p.logged("waiting up to 8 s for 1 open connection(s)"));
    // Waits for up to five seconds.
    assert_eq!(p.ended().code(), Some(0));
    assert!(p.logged("server stopped"));
}
