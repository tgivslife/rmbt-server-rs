//! What the server writes into its log.

use std::io::Write;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use rmbt_server::config::constants::GREETING;
use rustls::version::TLS13;

use super::{UPGRADE, UUID, request, token};
use crate::support::client::Client;
use crate::support::net::connect;
use crate::support::program::Program;
use crate::support::{make_test_token, make_v1, now_secs, v2_bare};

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
