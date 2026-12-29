use std::io::ErrorKind;
use std::net::Shutdown;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rmbt_server::config::constants::GREETING;
use rmbt_server::config::{Config, SecretKey};
use rmbt_server::events::{ConnInfo, EventSink};
use rmbt_server::protocol::greeting::run_greeting;

use crate::support::client::{Client, session};
use crate::support::net::Collector;
use crate::support::{make_test_token, make_v1, now_secs};

const UUID: &str = "8723358c-2037-4029-a70c-91e5d9d35cf3";

/// UUID, token type and key label of an accepted client, nothing after QUIT, or the kind of error.
type Outcome = Result<Option<(String, &'static str, String)>, ErrorKind>;

#[expect(clippy::unnecessary_wraps, reason = "compared with an Outcome")]
fn accepted(uuid: &str, token_type: &'static str, label: &str) -> Outcome {
    Ok(Some((uuid.into(), token_type, label.into())))
}

fn conn(sink: Option<EventSink>) -> ConnInfo {
    ConnInfo {
        id: 1,
        client: "127.0.0.*".into(),
        tls: false,
        sink: sink.map(Arc::new),
    }
}

/// Run the greeting against a client that does what `talk` says.
fn greet(
    over_websocket: bool,
    config: &Config,
    sink: Option<EventSink>,
    talk: impl FnOnce(&mut Client),
) -> Outcome {
    let keys = [
        SecretKey {
            key: "old-secret".into(),
            label: "old".into(),
        },
        SecretKey {
            key: "new-secret".into(),
            label: "new".into(),
        },
    ];
    let conn = conn(sink);
    let (mut client, mut stream) = session(over_websocket);
    thread::scope(|scope| {
        let served = scope.spawn(move || {
            run_greeting(&mut stream, &conn, config, &keys, || ())
                .map(|g| g.map(|g| (g.uuid, g.token_type, g.label)))
                .map_err(|e| e.kind())
        });
        talk(&mut client);
        served.join().unwrap()
    })
}

/// Read the server's opening, send `line`, and expect `answer`.
fn say(line: &str, answer: &str) -> impl FnOnce(&mut Client) {
    let (line, answer) = (line.to_string(), answer.to_string());
    move |c| {
        assert_eq!(c.line(), GREETING);
        assert_eq!(c.line(), "ACCEPT TOKEN QUIT\n");
        c.send(&line);
        assert_eq!(c.line(), answer);
    }
}

fn v1(start_in: i64) -> String {
    make_v1("new-secret", UUID, now_secs() + start_in)
}

fn combined(issued_for: &str) -> String {
    make_test_token("new-secret", UUID, now_secs(), issued_for.parse().unwrap())
}

#[test]
fn a_valid_token_is_answered_with_the_chunk_sizes() {
    for over_websocket in [false, true] {
        for (token, token_type) in [(v1(0), "v1"), (combined("127.0.0.1"), "v2")] {
            let got = greet(over_websocket, &Config::default(), None, |c| {
                say(&format!("TOKEN {token}"), "OK\n")(c);
                assert_eq!(c.line(), "CHUNKSIZE 4096 4096 4194304\n");
            });
            assert_eq!(got, accepted(UUID, token_type, "new"));
        }
    }
}

#[test]
fn empty_lines_before_the_token_are_skipped() {
    let got = greet(
        false,
        &Config::default(),
        None,
        say(&format!("\r\n\n  \nTOKEN {}", v1(0)), "OK\n"),
    );
    assert_eq!(got, accepted(UUID, "v1", "new"));
}

#[test]
fn an_early_client_waits_for_its_start_time() {
    let begin = Instant::now();
    let got = greet(
        false,
        &Config::default(),
        None,
        say(&format!("TOKEN {}", v1(2)), "OK\n"),
    );
    assert_eq!(got, accepted(UUID, "v1", "new"));
    // The token counts in whole seconds, so the wait is one to two of them.
    assert!(
        begin.elapsed() >= Duration::from_secs(1),
        "{:?}",
        begin.elapsed()
    );
}

#[test]
fn a_refused_token_ends_the_session() {
    for over_websocket in [false, true] {
        let got = greet(
            over_websocket,
            &Config::default(),
            None,
            say("TOKEN garbage", "ERR\n"),
        );
        assert_eq!(got, Err(ErrorKind::PermissionDenied));
    }
}

#[test]
fn anything_but_a_token_ends_the_session() {
    for line in ["PING", "TOKEN", "token x", " TOKEN x"] {
        let got = greet(false, &Config::default(), None, say(line, "ERR\n"));
        assert_eq!(got, Err(ErrorKind::InvalidData), "{line}");
    }
}

/// It counts as refused, not as a client that left.
#[test]
fn a_refused_client_need_not_wait_for_the_answer() {
    for (line, expected) in [
        ("TOKEN garbage", ErrorKind::PermissionDenied),
        ("PING", ErrorKind::InvalidData),
    ] {
        let (mut client, mut stream) = session(false);
        let tcp = stream.tcp().clone();
        let served = thread::spawn(move || {
            run_greeting(&mut stream, &conn(None), &Config::default(), &[], || ())
                .err()
                .map(|e| e.kind())
        });
        assert_eq!(client.line(), GREETING);
        assert_eq!(client.line(), "ACCEPT TOKEN QUIT\n");
        // Now the answer cannot be sent.
        tcp.socket().shutdown(Shutdown::Write).unwrap();
        client.send(line);
        assert_eq!(served.join().unwrap(), Some(expected), "{line}");
    }
}

#[test]
fn quit_instead_of_a_token() {
    let got = greet(false, &Config::default(), None, say("QUIT", "BYE\n"));
    assert_eq!(got, Ok(None));
}

#[test]
fn without_token_check_any_token_will_do() {
    let config = Config {
        check_token: false,
        ..Config::default()
    };
    assert_eq!(
        greet(false, &config, None, say("TOKEN some_thing", "OK\n")),
        accepted("some", "v1", "")
    );
    assert_eq!(
        greet(false, &config, None, say("TOKEN some_#v2#thing", "OK\n")),
        accepted("some", "v2", "")
    );
}

#[test]
fn auth_events_tell_the_result() {
    let checked = Config::default();
    let unchecked = Config {
        check_token: false,
        ..Config::default()
    };
    let v2_only = Config {
        v2_only: true,
        ..Config::default()
    };
    let other_key = make_v1("other-secret", UUID, now_secs());
    for (config, token, answer, token_type, result) in [
        (
            &checked,
            v1(0),
            "OK\n",
            "v1",
            r#""accepted","secret":"new""#,
        ),
        (&unchecked, v1(0), "OK\n", "v1", r#""not_checked""#),
        (
            &checked,
            other_key,
            "ERR\n",
            "v1",
            r#""rejected","reason":"invalid_hmac""#,
        ),
        (
            &checked,
            combined("192.0.2.1"),
            "ERR\n",
            "v2",
            r#""rejected","reason":"invalid_ip""#,
        ),
        (
            &checked,
            v1(100),
            "ERR\n",
            "v1",
            r#""rejected","reason":"too_early""#,
        ),
        (
            &checked,
            v1(-100),
            "ERR\n",
            "v1",
            r#""rejected","reason":"too_late""#,
        ),
        (
            &checked,
            format!("{UUID}_x"),
            "ERR\n",
            "v1",
            r#""rejected","reason":"parse_error""#,
        ),
        (
            &v2_only,
            v1(0),
            "ERR\n",
            "v1",
            r#""rejected","reason":"v2_required""#,
        ),
    ] {
        let (sink, collector) = Collector::new();
        let _ = greet(
            false,
            config,
            Some(sink),
            say(&format!("TOKEN {token}"), answer),
        );
        let expected = format!(
            r#" auth - {{"event":"auth","conn":1,"client":"127.0.0.*","uuid":"{UUID}","token":"{token_type}","result":{result}}}"#
        );
        let event = collector.next();
        assert!(
            event.ends_with(&expected),
            "{event}\nexpected at the end: {expected}"
        );
    }
}

/// The signature is enough to log in, so it must not take the place of a missing UUID, which is
/// logged.
#[test]
fn without_a_uuid_nothing_is_reported_in_its_place() {
    let config = Config::default();
    let token = combined("127.0.0.1");
    let (_, signature) = token.split_once("#v2#").unwrap();
    for (token, answer, outcome) in [
        (
            format!("#v2#{signature}"),
            "OK\n",
            accepted("", "v2", "new"),
        ),
        (
            signature.to_string(),
            "ERR\n",
            Err(ErrorKind::PermissionDenied),
        ),
        // Signatures without the `=` at the end, v2 and v1. Many have only letters and digits.
        ("a".repeat(22), "ERR\n", Err(ErrorKind::PermissionDenied)),
        ("a".repeat(27), "ERR\n", Err(ErrorKind::PermissionDenied)),
    ] {
        let (sink, collector) = Collector::new();
        let line = format!("TOKEN {token}");
        let got = greet(false, &config, Some(sink), say(&line, answer));
        assert_eq!(got, outcome);
        let event = collector.next();
        assert!(event.contains(r#""uuid":"","#), "{event}");
    }
}
