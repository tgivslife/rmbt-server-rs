// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use std::io::{ErrorKind, Read, Write};
use std::net::IpAddr;
use std::sync::Arc;
use std::thread;

use rmbt_server::config::SecretKey;
use rmbt_server::http::detect_and_upgrade;
use rmbt_server::http::ip::{IpAnswer, IpError, ip_response};
use rmbt_server::stream::Transport;
use rmbt_server::tls::build_tls_config;
use rustls::version::TLS13;

use crate::support::net::{CLIENT_IP, TestCert, conn_info, serve, tcp_pair};
use crate::support::{ip_signature, make_test_token, now_secs};

const UUID: &str = "f71d53f4-c67c-4b99-b319-979f714cd408";

fn key(key: &str, label: &str) -> SecretKey {
    SecretKey {
        key: key.into(),
        label: label.into(),
    }
}

/// Two control servers, each with its own key for this measurement server.
fn keys() -> Vec<SecretKey> {
    vec![
        key("control-a-secret", "control-a"),
        key("control-b-secret", "control-b"),
    ]
}

/// Token issued by control server B for `issued_for`.
fn token_b(issued_for: &str) -> String {
    make_test_token(
        "control-b-secret",
        UUID,
        now_secs(),
        issued_for.parse().unwrap(),
    )
}

/// Request `fields` (a JSON object body without braces) plus a valid token
/// issued for `public`, answered for a client at `public`.
fn answer(fields: &str, public: &str) -> Result<IpAnswer, IpError> {
    let sep = if fields.is_empty() { "" } else { "," };
    let body = format!(r#"{{"token":"{}"{sep}{fields}}}"#, token_b(public));
    ip_response(body.as_bytes(), public.parse().unwrap(), &keys(), 1)
}

fn json(fields: &str, public: &str) -> String {
    answer(fields, public).ok().unwrap().json
}

fn status(body: &str) -> &'static str {
    match ip_response(body.as_bytes(), "203.0.113.1".parse().unwrap(), &keys(), 1) {
        Ok(_) => "200",
        Err((status, _)) => &status[..3],
    }
}

#[test]
fn nat_types_match_control_server() {
    // Expected values taken from c01.netztest.at for the same inputs.
    let p = "213.47.60.109";
    let nat = |fields: &str| json(fields, p);
    assert!(nat("").starts_with(r#"{"v":"4","ip":"213.47.60.109","nat_type":"is_ipv4","#));
    assert!(
        nat(r#""client_ip_local":"192.168.1.5""#)
            .contains(r#""nat_type":"nat_local_to_public_ipv4""#)
    );
    assert!(nat(r#""client_ip_local":"213.47.60.109""#).contains(r#""nat_type":"no_nat_ipv4""#));
    assert!(
        nat(r#""client_ip_local":"::ffff:213.47.60.109""#).contains(r#""nat_type":"no_nat_ipv4""#)
    );
    assert!(
        nat(r#""client_ip_local":"fe80::1""#).contains(r#""nat_type":"nat_ipv6_to_public_ipv4""#)
    );
    assert!(nat(r#""client_ip_local":null,"client_uuid":"x""#).contains(r#""nat_type":"is_ipv4""#));
    assert!(nat(r#""client_ip_local":"  ""#).contains(r#""nat_type":"is_ipv4""#));
}

/// As in Java: the old site-local range of IPv6 counts as local, the one used today (`fd00::`)
/// does not.
#[test]
fn local_addresses_match_java() {
    let nat = |local: &str, public| json(&format!(r#""client_ip_local":"{local}""#), public);
    for local in ["127.0.0.1", "169.254.1.1", "172.16.0.1"] {
        let answer = nat(local, "203.0.113.1");
        assert!(answer.contains("nat_local_to_public_ipv4"), "{local}");
    }
    for local in ["::1", "fe80::1", "febf::1", "fec0::1", "feff::1"] {
        let answer = nat(local, "2001:db8::1");
        assert!(answer.contains("nat_local_to_public_ipv6"), "{local}");
    }
    let answer = nat("fd00::1", "2001:db8::1");
    assert!(answer.contains("nat_public_to_public_ipv6"), "{answer}");
}

#[test]
fn ipv6_and_mapped_clients() {
    let r = json(r#""client_ip_local":"2001:db8::1""#, "2001:db8::1");
    assert!(r.starts_with(r#"{"v":"6","ip":"2001:db8::1","nat_type":"no_nat_ipv6","#));
    // Dual-stack listener: IPv4 client shows up as ::ffff:a.b.c.d.
    let r = json("", "::ffff:198.51.100.7");
    assert!(
        r.starts_with(r#"{"v":"4","ip":"198.51.100.7","nat_type":"is_ipv4","matching_ip":true,"#)
    );
    assert!(
        json(r#""client_ip_local":"10.0.0.2""#, "10.0.0.1")
            .contains(r#""nat_type":"nat_local_to_local_ipv4""#)
    );
}

#[test]
fn rejects_bad_requests() {
    let tok = token_b("203.0.113.1");
    assert_eq!(status(""), "400");
    assert_eq!(status("{x"), "400");
    assert_eq!(status("[]"), "400");
    assert_eq!(
        status(&format!(r#"{{"token":"{tok}","client_ip_local":"nope"}}"#)),
        "400"
    );
    assert_eq!(
        status(&format!(r#"{{"token":"{tok}","client_ip_local":5}}"#)),
        "400"
    );
    assert_eq!(
        status(&format!(r#"{{"token":"{tok}","client_ip_local":{{}}}}"#)),
        "400"
    );
    assert_eq!(status(r#"{"token":5}"#), "400");
}

#[test]
fn without_token_the_answer_is_unsigned() {
    let ip = "203.0.113.1".parse().unwrap();
    for body in [
        "{}",
        r#"{"token":null}"#,
        r#"{"token":"  "}"#,
        r#"{"client_ip_local":"192.168.1.5"}"#,
    ] {
        let a = ip_response(body.as_bytes(), ip, &keys(), 1).ok().unwrap();
        assert!(
            !a.json.contains("matching_ip") && !a.json.contains("signature"),
            "{}",
            a.json
        );
        assert!(a.note.contains("unsigned"), "{}", a.note);
    }
    let a = ip_response(br#"{"client_ip_local":"192.168.1.5"}"#, ip, &keys(), 1)
        .ok()
        .unwrap();
    assert_eq!(
        a.json,
        r#"{"v":"4","ip":"203.0.113.1","nat_type":"nat_local_to_public_ipv4"}"#
    );
}

#[test]
fn a_given_token_must_be_valid() {
    assert_eq!(status(r#"{"token":"garbage"}"#), "403");
    let unknown = make_test_token(
        "unknown-secret",
        UUID,
        now_secs(),
        "203.0.113.1".parse().unwrap(),
    );
    assert_eq!(status(&format!(r#"{{"token":"{unknown}"}}"#)), "403");
}

/// The time shows whether a clock is wrong.
#[test]
fn a_refused_token_gets_the_reason() {
    let ip = "203.0.113.1".parse().unwrap();
    for (start, reason) in [
        (now_secs() - 3600, "token expired: client is 36"),
        (now_secs() + 3600, "token not valid yet: client is 3"),
    ] {
        let token = make_test_token("control-a-secret", UUID, start, ip);
        let body = format!(r#"{{"token":"{token}"}}"#);
        let (status, message) = ip_response(body.as_bytes(), ip, &keys(), 1).err().unwrap();
        assert_eq!(status, "403 Forbidden");
        let expected = format!("invalid token: {reason}");
        assert!(message.starts_with(&expected), "{message}");
    }
}

#[test]
fn signs_with_the_key_that_issued_the_token() {
    let a = answer(r#""test_uuid":"ignored""#, "203.0.113.1")
        .ok()
        .unwrap();
    assert!(a.note.contains("key 'control-b'"), "{}", a.note);
    assert!(!a.json.contains("is_proxy"));
    assert!(!a.json.contains("salt"));

    let ip = "203.0.113.1".parse().unwrap();
    let sig_b = ip_signature("control-b-secret", ip, UUID);
    let sig_a = ip_signature("control-a-secret", ip, UUID);
    assert!(a.json.contains(&format!(r#""signature":"{sig_b}""#)));
    assert!(!a.json.contains(&sig_a));
}

#[test]
fn matching_ip_reports_whether_the_token_was_issued_for_this_address() {
    let same = answer("", "203.0.113.1").ok().unwrap();
    assert!(same.json.contains(r#""matching_ip":true"#));

    // Control server saw IPv4, this server sees IPv6: still signed, matching_ip false.
    let body = format!(r#"{{"token":"{}"}}"#, token_b("203.0.113.1"));
    let other = ip_response(body.as_bytes(), "2001:db8::7".parse().unwrap(), &keys(), 1)
        .ok()
        .unwrap();
    assert!(other.json.contains(r#""ip":"2001:db8::7""#));
    assert!(other.json.contains(r#""matching_ip":false"#));
    assert!(other.json.contains(r#""signature":"#));
    let reason = "matching_ip=false (source IP does not match token), signed";
    assert!(other.note.ends_with(reason), "{}", other.note);
}

#[test]
fn without_keys_a_token_is_refused() {
    // No secret key file (possible with --no-token-check): no token can be verified.
    let ip = "203.0.113.1".parse().unwrap();
    let body = format!(r#"{{"token":"{}"}}"#, token_b("203.0.113.1"));
    assert!(ip_response(body.as_bytes(), ip, &[], 1).is_err());
    assert_eq!(
        ip_response(b"{}", ip, &[], 1).ok().unwrap().json,
        r#"{"v":"4","ip":"203.0.113.1","nat_type":"is_ipv4"}"#
    );
}

#[test]
fn content_type() {
    let code = |header: &str| post(header, "{}").0[9..12].to_string();
    assert_eq!(code("Content-Type: application/json\r\n"), "200");
    assert_eq!(
        code("Content-Type: Application/JSON; charset=utf-8\r\n"),
        "200"
    );
    assert_eq!(code("Content-Type: text/plain\r\n"), "415");
    assert_eq!(code(""), "415");
}

#[test]
fn parses_uuid() {
    // The UUID in the token is what the signature covers, whatever its case.
    let ip = "203.0.113.1".parse().unwrap();
    let with = |uuid: &str| {
        let token = make_test_token("control-a-secret", uuid, now_secs(), ip);
        ip_response(
            format!(r#"{{"token":"{token}"}}"#).as_bytes(),
            ip,
            &keys(),
            1,
        )
    };
    let signature = ip_signature("control-a-secret", ip, UUID);
    assert!(with(UUID).ok().unwrap().json.contains(&signature));
    assert!(
        with(&UUID.to_uppercase())
            .ok()
            .unwrap()
            .json
            .contains(&signature)
    );

    let refused = |uuid: &str| with(uuid).err().unwrap();
    assert_eq!(
        refused(&format!("O{UUID}")),
        ("403 Forbidden", "invalid token: malformed".into())
    );
    assert_eq!(
        refused("f71d53f4c67c4b99b319979f714cd408"),
        ("403 Forbidden", "invalid token: malformed".into())
    );
    for uuid in [
        "+71d53f4-c67c-4b99-b319-979f714cd408",
        "f71d53f4c-67c-4b99-b319-979f714cd408",
    ] {
        let reason = "invalid token: malformed open test UUID".to_string();
        assert_eq!(refused(uuid), ("403 Forbidden", reason), "{uuid}");
    }
}

#[test]
fn signature_binds_ip_and_uuid() {
    let sign = |key_text: &str, uuid: &str, ip: &str| {
        let ip: IpAddr = ip.parse().unwrap();
        let token = make_test_token(key_text, uuid, now_secs(), ip);
        let a = ip_response(
            format!(r#"{{"token":"{token}"}}"#).as_bytes(),
            ip,
            &[key(key_text, "k")],
            1,
        );
        let v: serde_json::Value = serde_json::from_str(&a.ok().unwrap().json).unwrap();
        v["signature"].as_str().unwrap().to_string()
    };
    let sig = sign("testkey12345", UUID, "203.0.113.1");
    // Reference value, cross-checked with the Java verifier in the original's ip-signature.md.
    assert_eq!(sig, "HVDXiyb2awlRvPhVIx5y/ERz113y0rnCMCHyU2ktAcA=");
    // IPv4 and its mapped form sign identically.
    assert_eq!(sig, sign("testkey12345", UUID, "::ffff:203.0.113.1"));
    // Any change of IP, UUID or key changes the signature.
    assert_ne!(sig, sign("testkey12345", UUID, "203.0.113.2"));
    assert_ne!(
        sig,
        sign(
            "testkey12345",
            "f61d53f4-c67c-4b99-b319-979f714cd408",
            "203.0.113.1"
        )
    );
    assert_ne!(sig, sign("otherkey", UUID, "203.0.113.1"));
}

// ── Over HTTP, not covered by the original's tests ──────────────────────────────

const NO_CACHE: &str = "Cache-Control: no-cache, no-store, max-age=0, must-revalidate\r\n";

/// `POST /ip` with `body` and its length; `headers` are complete lines.
fn post(headers: &str, body: &str) -> (String, std::io::Result<String>) {
    let request = format!(
        "POST /ip HTTP/1.1\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    serve(&request, false, &keys())
}

#[test]
fn post_answers_with_the_address_of_the_connection() {
    let (response, served) = post("Content-Type: application/json\r\n", "{}");
    let body = r#"{"v":"4","ip":"203.0.113.42","nat_type":"is_ipv4"}"#;
    assert_eq!(
        response,
        format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n{NO_CACHE}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    );
    assert_eq!(
        served.unwrap(),
        "POST /ip -> 200 (is_ipv4, no token, unsigned)"
    );
}

#[test]
fn post_with_a_token_is_signed() {
    let body = format!(r#"{{"token":"{}"}}"#, token_b(CLIENT_IP));
    let (response, served) = post("content-type: application/json\r\n", &body);
    let signature = ip_signature("control-b-secret", CLIENT_IP.parse().unwrap(), UUID);
    let expected = format!(
        r#"{{"v":"4","ip":"203.0.113.42","nat_type":"is_ipv4","matching_ip":true,"signature":"{signature}"}}"#
    );
    assert!(
        response.ends_with(&format!("\r\n\r\n{expected}")),
        "{response}"
    );
    assert_eq!(
        served.unwrap(),
        "POST /ip -> 200 (is_ipv4, key 'control-b', matching_ip=true, signed)"
    );
}

#[test]
fn preflight_and_cross_origin_answers() {
    let request = "OPTIONS /ip HTTP/1.1\r\nOrigin: https://example.com\r\nAccess-Control-Request-Headers: content-type\r\n\r\n";
    let (response, served) = serve(request, true, &keys());
    assert_eq!(
        response,
        format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nStrict-Transport-Security: max-age=31536000\r\n\
             Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: POST, OPTIONS\r\n\
             Access-Control-Allow-Headers: content-type\r\nAccess-Control-Max-Age: 1800\r\n\
             {NO_CACHE}Content-Length: 0\r\n\r\n"
        )
    );
    assert_eq!(served.unwrap(), "OPTIONS /ip -> 200");

    let header = "\r\nAccess-Control-Allow-Origin: *\r\n";
    let (response, _) = post("Content-Type: application/json\r\nOrigin: null\r\n", "{}");
    assert!(response.contains(header), "{response}");
    // Without it a browser would not show the page what is wrong.
    let request = "GET /ip HTTP/1.1\r\nOrigin: https://example.com\r\n\r\n";
    let (response, _) = serve(request, false, &keys());
    assert!(response.starts_with("HTTP/1.1 405 "), "{response}");
    assert!(response.contains(header), "{response}");
}

#[test]
fn unsuitable_requests_get_their_status() {
    let (response, served) = serve("GET /ip HTTP/1.1\r\n\r\n", false, &keys());
    assert!(
        response.starts_with(
            "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nAllow: POST, OPTIONS\r\n"
        ),
        "{response}"
    );
    assert_eq!(served.unwrap(), "GET /ip -> 405");

    // The second is one list in two headers.
    for encoding in ["chunked", "gzip\r\nTransfer-Encoding: Chunked"] {
        let request = format!("POST /ip HTTP/1.1\r\nTransfer-Encoding: {encoding}\r\n\r\n");
        let (response, _) = serve(&request, false, &keys());
        assert!(
            response.starts_with("HTTP/1.1 411 Length Required\r\n"),
            "{response}"
        );
        assert!(
            response.ends_with(r#"{"error":["Content-Length required"]}"#),
            "{response}"
        );
    }

    let (response, _) = post("Content-Type: text/plain\r\n", "{}");
    let head =
        "HTTP/1.1 415 Unsupported Media Type\r\nConnection: close\r\nAccept: application/json\r\n";
    assert!(response.starts_with(head), "{response}");

    // The limit is 8192 bytes.
    let json = "Content-Type: application/json\r\n";
    let (response, _) = post(json, &format!("{{}}{}", " ".repeat(8190)));
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    let (response, _) = post(json, &format!("{{}}{}", " ".repeat(8191)));
    assert!(
        response.starts_with("HTTP/1.1 413 Content Too Large\r\n"),
        "{response}"
    );
}

/// The client announces 1 MiB, sends 64 KiB and waits: the answer comes without the rest.
#[test]
fn only_a_part_of_too_long_a_body_is_read() {
    let (mut client, server) = tcp_pair();
    let served = thread::spawn(move || {
        detect_and_upgrade(Transport::plain(server), false, &[], &conn_info(None)).is_ok()
    });
    let head = "POST /ip HTTP/1.1\r\nContent-Length: 1048576\r\n\r\n";
    client.write_all(head.as_bytes()).unwrap();
    client.write_all(" ".repeat(64 * 1024).as_bytes()).unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 413 "), "{response}");
    assert!(served.join().unwrap());
}

/// Only a `POST` has a body to read.
#[test]
fn a_bad_length_matters_only_for_a_post() {
    for (method, status) in [("OPTIONS", "200"), ("GET", "405")] {
        let request = format!("{method} /ip HTTP/1.1\r\nContent-Length: ten\r\n\r\n");
        let (response, served) = serve(&request, false, &keys());
        assert_eq!(&response[9..12], status, "{method}");
        assert_eq!(served.unwrap(), format!("{method} /ip -> {status}"));
    }
}

#[test]
fn an_incomplete_request_is_not_answered() {
    let (response, served) = serve(
        "POST /ip HTTP/1.1\r\nContent-Length: 10\r\n\r\n{}",
        false,
        &keys(),
    );
    assert_eq!(
        (response.as_str(), served.unwrap_err().kind()),
        ("", ErrorKind::UnexpectedEof)
    );
    let (response, served) = serve(
        "POST /ip HTTP/1.1\r\nContent-Length: ten\r\n\r\n",
        false,
        &keys(),
    );
    assert_eq!(
        (response.as_str(), served.unwrap_err().kind()),
        ("", ErrorKind::InvalidData)
    );
}

#[test]
fn over_tls_the_answer_ends_cleanly() {
    let cert = TestCert::new();
    let config = Arc::new(build_tls_config(cert.cert.path(), cert.key.path(), false).unwrap());
    let (client, server) = tcp_pair();
    let served = thread::spawn(move || {
        detect_and_upgrade(
            Transport::tls(server, config).unwrap(),
            true,
            &[],
            &conn_info(None),
        )
        .is_ok()
    });
    let mut client = cert.client(client, &[&TLS13]);
    client.write_all(b"OPTIONS /ip HTTP/1.1\r\n\r\n").unwrap();
    // Without the TLS end marker this would be an error.
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    assert!(
        response.contains("\r\nStrict-Transport-Security: max-age=31536000\r\n"),
        "{response}"
    );
    assert!(served.join().unwrap());
}
