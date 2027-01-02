//! The real program, started with command-line options and used over the network.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener};
use std::process::Command;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use log::LevelFilter;
use rmbt_server::config::constants::{GREETING, MAX_WRITE_SIZE};
use rmbt_server::http::version;
use rustls::version::{TLS12, TLS13};
use tungstenite::{Error, Message, WebSocket};

use crate::support::client::Client;
use crate::support::net::{Collector, TempFile, TestCert, connect, next_event};
use crate::support::program::{Program, free_addr, run};
use crate::support::{make_test_token, make_v1, now_secs, v2_bare};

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

// ── Events ──────────────────────────────────────────────────────────────────────

#[test]
fn a_measurement_is_reported_to_syslog() {
    let (_, collector) = Collector::new();
    let p = Program::start(&["--syslog", &collector.addr(), "-l", "127.0.0.1:0"]);
    let (id, startup) = next_event(&collector);
    assert_eq!(id, "lifecycle");
    assert_eq!(
        (
            &startup["workers"],
            &startup["tcp_listeners"],
            &startup["tls_listeners"]
        ),
        (&4.into(), &2.into(), &1.into())
    );

    measure(&mut Client::connect(connect(p.tcp), false), &token());
    let (id, event) = next_event(&collector);
    assert_eq!(
        (id.as_str(), &event["client"], &event["tls"]),
        ("connect", &"127.0.0.*".into(), &false.into())
    );
    let (id, event) = next_event(&collector);
    assert_eq!(
        (id.as_str(), &event["result"], &event["secret"]),
        ("auth", &"accepted".into(), &"new".into())
    );
    let (id, event) = next_event(&collector);
    assert_eq!(
        (id.as_str(), &event["end"], &event["uuid"]),
        ("close", &"quit".into(), &UUID.into())
    );
    assert_eq!(
        (&event["commands"], &event["ping_count"]),
        (&3.into(), &1.into())
    );
    assert_eq!(
        (&event["dl_total_bytes"], &event["ul_total_bytes"]),
        (&8192.into(), &8192.into())
    );

    // One that leaves in the middle of a download, as the apps for phones do.
    let mut client = Client::connect(connect(p.tcp), false);
    client.send(&format!("TOKEN {}", token()));
    while client.line() != ACCEPT {}
    client.send("GETTIME 30");
    for _ in 0..1000 {
        client.chunk(4096);
    }
    drop(client);
    let (_, event) = std::iter::repeat_with(|| next_event(&collector))
        .find(|(id, _)| id == "close")
        .unwrap();
    assert_eq!(event["end"], "disconnect");
    // The last write does not count if the client leaves during it.
    let counted = event["dl_bytes"].as_u64().unwrap();
    assert!(counted + MAX_WRITE_SIZE as u64 >= 1000 * 4096, "{event}");
}

/// systemd and shells do not pass `HOSTNAME` on, containers have it.
#[test]
fn events_have_the_name_of_the_machine() {
    let machine = if cfg!(windows) {
        std::env::var("COMPUTERNAME").unwrap()
    } else {
        let output = Command::new("uname").arg("-n").output().unwrap();
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    };
    assert_ne!(machine, "");
    for (variable, name) in [
        (None, machine.as_str()),
        (Some(""), machine.as_str()),
        (Some("own-name"), "own-name"),
    ] {
        let (_, collector) = Collector::new();
        let syslog = ["--syslog", &collector.addr()];
        let _p = Program::start_with_variable("HOSTNAME", variable, &syslog);
        let event = collector.next();
        assert_eq!(event.split(' ').nth(2), Some(name), "{variable:?}: {event}");
    }
}

#[test]
fn close_events_tell_how_a_connection_ended() {
    let (_, collector) = Collector::new();
    let p = Program::start(&["--syslog", &collector.addr(), "--log-full-ip"]);
    assert_eq!(next_event(&collector).0, "lifecycle");
    for (addr, sent, end) in [
        (
            p.tcp,
            "GET /version HTTP/1.1\r\n\r\n".to_string(),
            "version",
        ),
        (
            p.tcp,
            "OPTIONS /ip HTTP/1.1\r\n\r\n".to_string(),
            "ip_check",
        ),
        (
            p.tcp,
            "GET / HTTP/1.1\r\n\r\n".to_string(),
            "upgrade_failed",
        ),
        (p.tcp, String::new(), "upgrade_disconnect"),
        (p.tcp, format!("{UPGRADE}TOKEN garbage\n"), "auth_failed"),
        (p.tcp, format!("{UPGRADE}TOKEN {}\n", token()), "disconnect"),
        (p.tcp, format!("{UPGRADE}QUIT\n"), "quit"),
        (p.tcp, UPGRADE.to_string(), "disconnect"),
        (p.tls, "GET / HTTP/1.1\r\n\r\n".to_string(), "tls_failed"),
        (p.tls, String::new(), "upgrade_disconnect"),
    ] {
        request(addr, &sent);
        let (id, event) = next_event(&collector);
        assert_eq!(
            (id.as_str(), &event["client"]),
            ("connect", &"127.0.0.1".into())
        );
        assert_eq!(next_end(&collector), end, "{sent}");
    }

    // A client that does not trust the certificate.
    let mut client = TestCert::new().client(connect(p.tls), &[&TLS13]);
    client.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap_err();
    assert_eq!(next_end(&collector), "tls_failed");

    // A WebSocket client that leaves without a closing message, before and after the login.
    let client = Client::connect(connect(p.tcp), true);
    drop(client);
    assert_eq!(next_end(&collector), "disconnect");
    let mut client = Client::connect(connect(p.tcp), true);
    client.send(&format!("TOKEN {}", token()));
    while client.line() != ACCEPT {}
    drop(client);
    assert_eq!(next_end(&collector), "disconnect");
}

/// The `end` of the next `close` event.
fn next_end(collector: &Collector) -> serde_json::Value {
    std::iter::repeat_with(|| next_event(collector))
        .find_map(|(id, mut event)| (id == "close").then(|| event["end"].take()))
        .unwrap()
}

// ── Log ─────────────────────────────────────────────────────────────────────────

/// In local time, here that of India and that of Newfoundland.
#[test]
fn the_log_has_the_time_and_its_difference_from_utc() {
    for (zone, difference) in [("IST-5:30", "+05:30"), ("NST3:30", "-03:30")] {
        let mut p = Program::start_with_variable("TZ", Some(zone), &[]);
        for line in p.log() {
            let (time, _) = line.split_once(" [").unwrap();
            assert!(time.ends_with(difference), "{line}");
            let time: jiff::Timestamp = time.parse().unwrap();
            assert!((now_secs() - time.as_second()).abs() < 20, "{line}");
        }
    }
}

#[test]
fn the_log_has_full_addresses_only_if_wanted() {
    let foreign = make_test_token("new-secret", UUID, now_secs(), "192.0.2.1".parse().unwrap());
    for (extra, client) in [
        (&[][..], "127.0.0.*"),
        (&["--log-full-ip"][..], "127.0.0.1"),
    ] {
        let mut p = Program::start(extra);
        request(p.tcp, &format!("{UPGRADE}TOKEN {foreign}\n"));
        assert!(p.logged(&format!("accepted TCP connection from {client}, port ")));
        assert!(p.logged(&format!("[conn 1] connection from {client}")));
        assert!(p.logged("[conn 1] v2 token rejected: source IP does not match token"));
        assert!(p.logged("[conn 1] closing connection"));
        for line in p.log().iter().filter(|line| !line.contains("listening on")) {
            // The second one is how a v2 token has it.
            for address in ["127.0.0.1", "7f000001"] {
                assert!(client == address || !line.contains(address), "{line}");
            }
        }
    }
}

/// In the same words as the `close` event.
#[test]
fn the_log_says_why_a_connection_ended() {
    let mut p = Program::start(&["-log", "info"]);
    let login = format!("{UPGRADE}TOKEN {}\n", token());
    for (id, (sent, logged)) in (1..).zip([
        (format!("{login}QUIT\n"), format!("; uuid={UUID} (quit)")),
        (login, format!("; uuid={UUID} (disconnect)")),
        (format!("{UPGRADE}TOKEN a\n"), " (auth_failed)".to_string()),
    ]) {
        request(p.tcp, &sent);
        let line = format!("[conn {id}] closing connection{logged}");
        assert!(p.logged(&line), "{:#?}", p.log());
    }
}

/// A token that is signed for this moment is enough for a measurement. So the log must not have
/// the signatures that would be correct for a rejected token, nor those of an accepted one.
#[test]
fn the_log_has_no_signatures() {
    // The level at which all libraries write down the most.
    let mut p = Program::start(&["-log", "trace"]);
    let now = now_secs();
    let (local, other) = ("127.0.0.1", "192.0.2.1");
    let mut id = 0;
    for over_websocket in [false, true] {
        for (key, ip, answer, logged) in [
            ("wrong", local, "ERR\n", "v2 token rejected: HMAC mismatch"),
            (
                "new-secret",
                other,
                "ERR\n",
                "v2 token rejected: source IP does not match token",
            ),
            (
                "new-secret",
                local,
                "OK\n",
                "v2 token HMAC accepted by key 'new'",
            ),
        ] {
            let token = make_test_token(key, UUID, now, ip.parse().unwrap());
            let mut c = Client::connect(connect(p.tcp), over_websocket);
            assert_eq!(c.line(), GREETING);
            assert_eq!(c.line(), "ACCEPT TOKEN QUIT\n");
            c.send(&format!("TOKEN {token}"));
            assert_eq!(c.line(), answer);
            drop(c);
            id += 1;
            assert!(p.logged(&format!("[conn {id}] {logged}")), "{:#?}", p.log());
            assert!(p.logged(&format!("[conn {id}] closing connection")));
        }
    }
    // Where a token does not belong, or without the UUID.
    let token = make_test_token("new-secret", UUID, now, local.parse().unwrap());
    let (v1, v2) = token.split_once("#v2#").unwrap();
    for sent in [
        format!("{UPGRADE}token {token}\n"),
        format!("{UPGRADE} TOKEN {v1}\n"),
        format!("{UPGRADE}TOKEN #v2#{v2}\nQUIT\n"),
        format!("{UPGRADE}TOKEN {v2}\n"),
        format!("{UPGRADE}TOKEN {token}\n{token}\nTOKEN {token}\nQUIT\n"),
        format!("TOKEN {token}\r\n\r\n"),
        format!("GET /?token={token} HTTP/1.1\r\n\r\n"),
        format!("{token} /ip HTTP/1.1\r\n\r\n"),
        format!("{token} /version HTTP/1.1\r\n\r\n"),
    ] {
        request(p.tcp, &sent);
        id += 1;
        assert!(p.logged(&format!("[conn {id}] closing connection")));
    }

    let log = p.log().join("\n");
    for key in ["old-secret", "new-secret", "wrong"] {
        let v1 = make_v1(key, UUID, now);
        let v1 = v1.rsplit('_').next().unwrap().trim_end_matches('=');
        assert!(!log.contains(v1), "{log}");
        for ip in [local, other] {
            let v2 = v2_bare(key, ip.parse().unwrap(), now as u32);
            let bytes = B64.decode(&v2).unwrap();
            let of_time = u64::from_be_bytes(bytes[4..12].try_into().unwrap());
            let of_ip = u32::from_be_bytes(bytes[12..].try_into().unwrap());
            let v2 = v2.trim_end_matches('=').to_string();
            for signature in [v2, format!("{of_time:016x}"), format!("{of_ip:08x}")] {
                assert!(!log.contains(&signature), "{key} {ip} {signature}: {log}");
            }
        }
    }
}

/// Any client can send one, just as it can break off the TLS handshake.
#[test]
fn a_refused_token_is_no_error_of_the_server() {
    let now = now_secs();
    let v1 = |key, start| make_v1(key, UUID, start);
    let v2 = |key, start, ip: &str| make_test_token(key, UUID, start, ip.parse().unwrap());
    let local = "127.0.0.1";
    let any = [
        (
            "abc".into(),
            "v1 token rejected: malformed, expected 3 parts",
        ),
        (v1("wrong", now), "v1 token rejected: HMAC mismatch; uuid="),
        (v2("wrong", now, local), "v2 token rejected: HMAC mismatch"),
        (
            v2("new-secret", now, "192.0.2.1"),
            "v2 token rejected: source IP does not match token",
        ),
        (
            v1("new-secret", now + 600),
            "v1 token rejected: token not valid yet: ",
        ),
        (
            v2("new-secret", now - 600, local),
            "v2 token rejected: token expired: ",
        ),
    ];
    let only_v2 = [(v1("new-secret", now), "v1 token rejected: no v2 part")];
    for (extra, tokens) in [(&[][..], &any[..]), (&["--v2-only"][..], &only_v2[..])] {
        let mut p = Program::start(extra);
        for (id, (token, logged)) in (1..).zip(tokens) {
            let answer = request(p.tcp, &format!("{UPGRADE}TOKEN {token}\n"));
            assert!(answer.ends_with("ERR\n"), "{answer}");
            assert!(
                p.logged(&format!("[INFO ] [conn {id}] {logged}")),
                "{:#?}",
                p.log()
            );
            assert!(p.logged(&format!("[conn {id}] closing connection")));
        }
        let log = p.log();
        assert!(!log.iter().any(|line| line.contains("[ERROR]")), "{log:#?}");
    }
}

/// With the UUID, so that the test can be found on the control server.
#[test]
fn a_token_refused_by_ip_is_in_the_log() {
    let mut p = Program::start(&[]);
    let body = format!(r#"{{"token":"{}"}}"#, make_v1("wrong", UUID, now_secs()));
    let length = body.len();
    let head = format!("Content-Type: application/json\r\nContent-Length: {length}\r\n");
    let answer = request(p.tcp, &format!("POST /ip HTTP/1.1\r\n{head}\r\n{body}"));
    assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
    let line = format!("[INFO ] [conn 1] token rejected: HMAC mismatch; uuid={UUID}");
    assert!(p.logged(&line), "{:#?}", p.log());
}

/// The README tells to look for the v1 tokens before `--v2-only` is used.
#[test]
fn the_log_has_the_version_and_the_key_of_a_token() {
    let mut p = Program::start(&[]);
    let now = now_secs();
    let local = "127.0.0.1".parse().unwrap();
    for (id, (version, token)) in (1..).zip([
        ("v1", make_v1("old-secret", UUID, now)),
        ("v2", make_test_token("old-secret", UUID, now, local)),
    ]) {
        request(p.tcp, &format!("{UPGRADE}TOKEN {token}\nQUIT\n"));
        let line = format!("[conn {id}] {version} token HMAC accepted by key 'old'; uuid={UUID}");
        assert!(p.logged(&line), "{:#?}", p.log());
    }
}

/// The same for one that sends something else.
#[test]
fn a_missing_token_is_no_error_of_the_server() {
    let mut p = Program::start(&[]);
    assert!(request(p.tcp, &format!("{UPGRADE}PING\n")).ends_with("ERR\n"));
    assert!(p.logged("[INFO ] [conn 1] expected TOKEN, got: \"PING\""));
    assert!(p.logged("[conn 1] closing connection"));
    let log = p.log();
    assert!(!log.iter().any(|line| line.contains("[ERROR]")), "{log:#?}");
}

/// A client could fill the disk otherwise. It is no error of the server either.
#[test]
fn only_the_first_unknown_command_of_a_connection_is_logged() {
    let mut p = Program::start(&["--no-token-check"]);
    for id in 1..3 {
        request(p.tcp, &format!("{UPGRADE}TOKEN a\nfirst\n\nthird\nQUIT\n"));
        assert!(p.logged(&format!("[conn {id}] closing connection")));
    }
    let log = p.log();
    let unknown: Vec<_> = log
        .iter()
        .filter(|line| line.contains("unknown command"))
        .collect();
    assert_eq!(unknown.len(), 2, "{unknown:?}");
    for (id, line) in (1..).zip(unknown) {
        let end = format!("[INFO ] [conn {id}] unknown command: \"first\"");
        assert!(line.ends_with(&end), "{line}");
    }
    // The debug log has them all.
    assert!(
        log.iter()
            .any(|line| line.ends_with("[conn 2] command: \"third\""))
    );
}

/// The WebSocket library has a level of its own, which must not be finer than the one asked for.
#[test]
fn the_websocket_library_keeps_to_the_log_level() {
    let log_of_a_close = |level| {
        let mut p = Program::start(&["-log", level]);
        let mut c = Client::connect(connect(p.tcp), true);
        assert_eq!(c.line(), GREETING);
        if let Client::WebSocket(socket) = &mut c {
            socket.close(None).unwrap();
        }
        assert!(p.logged("[conn 1] closing connection"));
        p.log().join("\n")
    };
    let info = log_of_a_close("info");
    assert!(!info.contains("[DEBUG]"), "{info}");
    let debug = log_of_a_close("debug");
    assert!(debug.contains("[DEBUG] Received close frame"), "{debug}");
}

/// The TLS library would log the name in full, up to 60 KB of it, so that clients could fill the disk.
#[test]
fn a_wrong_server_name_is_not_in_the_log() {
    let mut p = Program::start(&["-log", "trace"]);
    let mut client = p.cert.client(connect(p.tls), &[&TLS13]);
    let mut hello = Vec::new();
    client.conn.write_tls(&mut hello).unwrap();
    let name = hello.windows(9).position(|part| part == b"localhost");
    hello[name.unwrap() + 5] = b' ';
    client.sock.write_all(&hello).unwrap();
    assert!(p.logged("[INFO ] [conn 1] TLS handshake failed: "));
    assert!(p.logged("[conn 1] closing connection"));
    let log = p.log();
    assert!(
        !log.iter().any(|line| line.contains("local ost")),
        "{log:#?}"
    );
}

#[test]
fn a_refused_request_is_in_the_debug_log() {
    let mut p = Program::start(&["-log", "debug"]);
    for (id, sent, reason) in [
        (1, "HEAD / HTTP/1.1", "expected HTTP GET"),
        (
            2,
            "GET / HTTP/1.1",
            "no recognized Upgrade header (need 'websocket' or 'rmbt')",
        ),
        (
            3,
            r"GET / HTTP/1.1\r\nUpgrade: websocket",
            "missing Sec-WebSocket-Key",
        ),
    ] {
        request(p.tcp, &format!("{}\r\n\r\n", sent.replace(r"\r\n", "\r\n")));
        assert!(p.logged(&format!("[conn {id}] request: {sent}")), "{sent}");
        let failed = format!("[conn {id}] upgrade failed: {reason}");
        assert!(p.logged(&failed), "{sent}");
    }
}

#[test]
fn clients_cannot_forge_the_log() {
    let mut p = Program::start(&["--no-token-check"]);
    for (sent, logged) in [
        (
            "A\rforged /ip HTTP/1.1\r\n\r\n".to_string(),
            r"[conn 1] ip check A\rforged /ip -> 405",
        ),
        (
            "A\nforged / HTTP/1.1\r\n\r\n".to_string(),
            r"[conn 2] request: A\nforged / HTTP/1.1",
        ),
        (
            format!("{UPGRADE}a\rforged\x1b[2K\n"),
            r#"[conn 3] expected TOKEN, got: "a\rforged\u{1b}[2K"#,
        ),
    ] {
        request(p.tcp, &sent);
        assert!(p.logged(logged), "{logged}\n{:#?}", p.log());
    }
    assert!(p.logged("[conn 3] closing connection"));
    for line in p.log() {
        // Every line starts with the date.
        assert!(
            line.starts_with("20") && !line.contains(char::is_control),
            "{line:?}"
        );
    }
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
