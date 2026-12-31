// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

mod ip;
mod upgrade;
mod version;

use std::io::ErrorKind;

use rmbt_server::http::{Request, Response};

fn request(head: &str) -> Request {
    Request::read(&mut head.as_bytes()).ok().unwrap()
}

fn sent(response: &Response, add_hsts: bool) -> String {
    let mut out = Vec::new();
    response.send(&mut out, add_hsts).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn a_path_may_have_a_query() {
    let is_for =
        |target: &str, path| request(&format!("GET {target} HTTP/1.1\r\n\r\n")).is_for(path);
    for path in ["/ip", "/version"] {
        assert!(is_for(path, path));
        assert!(is_for(&format!("{path}?x=1"), path));
        assert!(!is_for(&format!("{path}/"), path));
        assert!(!is_for(&format!("{path}x"), path));
        assert!(!is_for(&format!("/RMBTControlServer{path}"), path));
        assert!(!is_for("/", path));
    }
}

// ── Not covered by the original's tests ─────────────────────────────────────────

#[test]
fn only_the_first_line_has_method_and_path() {
    assert_eq!(request("OPTIONS /ip HTTP/1.1\r\n\r\n").method(), "OPTIONS");
    for head in [
        "hello\r\n\r\n",
        "hello\r\nX: /ip x\r\n\r\n",
        "hello\nX: /ip x\r\n\r\n",
    ] {
        let request = request(head);
        assert_eq!(request.method(), "hello");
        assert!(!request.is_for("/ip"), "{head}");
    }
    assert_eq!(request("\r\n\r\n").method(), "");
}

#[test]
fn what_follows_the_head_is_not_read() {
    let mut data = &b"GET / HTTP/1.1\r\nHost: x\r\n\r\nTOKEN x\n"[..];
    let request = Request::read(&mut data).ok().unwrap();
    assert_eq!(request.text(), "GET / HTTP/1.1\r\nHost: x");
    assert_eq!(data, b"TOKEN x\n");
}

#[test]
fn only_the_first_byte_of_tls_is_read() {
    let mut data = &b"\x16\x03\x01"[..];
    assert!(Request::read(&mut data).ok().unwrap().is_tls());
    assert_eq!(data, b"\x03\x01");

    for head in ["GET /\x16 HTTP/1.1\r\nHost: \x16\r\n\r\n", "\n\x16\n\n"] {
        let request = request(head);
        assert!(!request.is_tls(), "{head:?}");
        assert_eq!(request.text(), head.trim_end(), "{head:?}");
    }
}

/// As when somebody types a request by hand. Both ways can be mixed.
#[test]
fn lines_may_end_with_a_line_feed_alone() {
    for head in [
        "GET /version HTTP/1.1\nHost: x\n\n",
        "GET /version HTTP/1.1\r\nHost: x\n\r\n",
        "GET /version HTTP/1.1\nHost: x\r\n\n",
    ] {
        let data = format!("{head}TOKEN x\n");
        let mut data = data.as_bytes();
        let request = Request::read(&mut data).ok().unwrap();
        assert!(request.is_for("/version"), "{head:?}");
        assert_eq!(request.header("Host"), Some("x"), "{head:?}");
        assert_eq!(data, b"TOKEN x\n", "{head:?}");
    }
}

#[test]
fn a_head_must_be_complete_and_not_too_long() {
    let error = |head: &str| Request::read(&mut head.as_bytes()).err().map(|e| e.kind());
    assert_eq!(error(""), Some(ErrorKind::UnexpectedEof));
    assert_eq!(error("GET / HTTP/1.1\r\n"), Some(ErrorKind::UnexpectedEof));

    let head = |length: usize| format!("GET /{}\r\n\r\n", "x".repeat(length - 9));
    assert_eq!(error(&head(8193)), None);
    assert_eq!(error(&head(8194)), Some(ErrorKind::InvalidData));
}

#[test]
fn headers_are_found_whatever_their_case_and_spaces() {
    let request = request(
        "GET /a:b HTTP/1.1\r\nHost: localhost:8080\r\nx-ONE:1\r\nX-Two : \t2 \r\n\
         X-List: a\r\nnothing\r\nx-list: b, c\r\nX-Short: 3\nX-Empty:\r\n\r\n",
    );
    assert_eq!(request.header("host"), Some("localhost:8080"));
    assert_eq!(request.header("X-One"), Some("1"));
    assert_eq!(request.header("X-Two"), Some("2"));
    // A line that ends with \n alone.
    assert_eq!(request.header("X-Short"), Some("3"));
    assert_eq!(request.header("X-Empty"), Some(""));
    assert_eq!(request.header("X-List"), Some("a"));
    assert!(request.headers("X-List").eq(["a", "b, c"]));
    // Neither a header without a colon nor one that is a part of another.
    for name in ["nothing", "One", "X", "GET /a"] {
        assert_eq!(request.header(name), None, "{name}");
    }
}

#[test]
fn the_length_of_the_body() {
    let length =
        |header: &str| request(&format!("POST / HTTP/1.1\r\n{header}\r\n\r\n")).content_length();
    assert_eq!(length("Host: x").unwrap(), 0);
    assert_eq!(length("content-length: 12").unwrap(), 12);
    for header in ["Content-Length: x", "Content-Length: -1", "Content-Length:"] {
        assert_eq!(length(header).unwrap_err().kind(), ErrorKind::InvalidData);
    }
}

#[test]
fn an_answer_ends_the_connection_and_has_a_length() {
    let response = Response::new("405 Method Not Allowed").header("Allow", "GET");
    assert_eq!(response.code(), "405");
    assert_eq!(
        sent(&response, false),
        "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nAllow: GET\r\nContent-Length: 0\r\n\r\n"
    );
    // In bytes, not characters.
    let response = Response::new("200 OK").body("text/plain", "ä".into());
    assert_eq!(
        sent(&response, false),
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nä"
    );
}

#[test]
fn hsts_comes_after_the_headers_about_the_connection() {
    let response = Response::new("426 Upgrade Required")
        .header("X-Other", "1")
        .connection_header("Upgrade", "RMBT");
    assert_eq!(
        sent(&response, true),
        "HTTP/1.1 426 Upgrade Required\r\nConnection: close\r\nUpgrade: RMBT\r\n\
         Strict-Transport-Security: max-age=31536000\r\nX-Other: 1\r\nContent-Length: 0\r\n\r\n"
    );
}

/// The next bytes already belong to the other protocol.
#[test]
fn a_switch_to_another_protocol_has_no_body() {
    let response = Response::switch_to("websocket").connection_header("Sec-WebSocket-Accept", "a");
    assert_eq!(
        sent(&response, true),
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Accept: a\r\nStrict-Transport-Security: max-age=31536000\r\n\r\n"
    );
}

#[test]
fn only_requests_from_other_sites_get_the_header_for_them() {
    let answer = |head: &str| sent(&Response::cross_origin(&request(head), "200 OK"), false);
    let header = "\r\nAccess-Control-Allow-Origin: *\r\n";
    assert!(answer("GET / HTTP/1.1\r\norigin: https://example.com\r\n\r\n").contains(header));
    assert!(!answer("GET / HTTP/1.1\r\nHost: x\r\n\r\n").contains(header));
}
