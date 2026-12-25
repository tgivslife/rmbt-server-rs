// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;
use std::io::{self, Read};
use std::net::IpAddr;

use super::{Request, Response};
use crate::config::SecretKey;
use crate::protocol::token::{TokenResult, check_ip_token};
use crate::stream::Transport;

type HmacSha256 = Hmac<Sha256>;

/// Upper bound for the request body; real requests are a few hundred bytes.
const MAX_BODY: u64 = 8192;

/// How much of an oversized body is read and discarded before answering 413.
const MAX_DRAIN: u64 = 64 * 1024;

/// The type of the request body and of all answers with a body.
const JSON: &str = "application/json";

/// Answer one request to `/ip`, mirroring `POST /RMBTControlServer/ip` of the
/// control server: the client's address as seen by this server, its IP
/// version and the NAT type derived from the optional `client_ip_local`.
///
/// The request may carry the speed-test `token`.  Its v1 part must then be
/// valid for one of `keys`, and that key signs the answer, so that the control
/// server which issued the token can verify the address; see
/// `ip-signature.md`.  `--no-token-check` does not apply here.  Unknown request
/// fields (e.g. `test_uuid`) are ignored.
///
/// Returns a short summary for logging.
pub fn handle(
    client: &mut Transport,
    request: &Request,
    add_hsts: bool,
    keys: &[SecretKey],
    conn_id: usize,
) -> io::Result<String> {
    let method = request.method();
    // The note is a detail for the log line, e.g. "is_ipv4, key 'x', matching_ip=true, signed".
    let (response, note) = match method {
        "OPTIONS" => {
            let headers = request.header("Access-Control-Request-Headers");
            let response = Response::cross_origin(request, "200 OK")
                .header("Access-Control-Allow-Methods", "POST, OPTIONS")
                .header("Access-Control-Allow-Headers", headers.unwrap_or(""))
                .header("Access-Control-Max-Age", "1800");
            (response, None)
        }
        "POST" => post(client, request, keys, conn_id)?,
        _ => {
            let response = Response::cross_origin(request, "405 Method Not Allowed");
            (response.header("Allow", "POST, OPTIONS"), None)
        }
    };
    let response = response.header(
        "Cache-Control",
        "no-cache, no-store, max-age=0, must-revalidate",
    );
    response.send(client, add_hsts)?;

    let code = response.code();
    Ok(match note {
        Some(note) => format!("{method} /ip -> {code} ({note})"),
        None => format!("{method} /ip -> {code}"),
    })
}

/// Read the body of a `POST` and build the answer, with the note for the log if it succeeded.
fn post(
    client: &mut Transport,
    request: &Request,
    keys: &[SecretKey],
    conn_id: usize,
) -> io::Result<(Response, Option<String>)> {
    // Browsers (e.g. the web client) call /ip cross-origin.
    let respond = |status| Response::cross_origin(request, status);
    let refuse = |status, message: &str| {
        let response = respond(status).body(JSON, error_body(message));
        Ok((response, None))
    };

    let mut encodings = request.headers("Transfer-Encoding");
    if encodings.any(|encoding| encoding.to_ascii_lowercase().contains("chunked")) {
        return refuse("411 Length Required", "Content-Length required");
    }
    let length = request.content_length()?;
    if length > MAX_BODY {
        // Discard (a bounded amount of) the unread body: closing a socket
        // with pending input makes the OS send an RST, which can destroy
        // the response before the client reads it.
        io::copy(&mut client.take(length.min(MAX_DRAIN)), &mut io::sink())?;
        return refuse("413 Content Too Large", "request body too large");
    }

    let mut body = Vec::new();
    client.take(length).read_to_end(&mut body)?;
    if (body.len() as u64) < length {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "request body truncated",
        ));
    }
    let public = client
        .peer_addr()
        .ok_or_else(|| io::Error::other("peer address unavailable"))?
        .ip();
    if !request.header("Content-Type").is_some_and(is_json) {
        let message = error_body("Content-Type must be application/json");
        let response = respond("415 Unsupported Media Type").header("Accept", JSON);
        return Ok((response.body(JSON, message), None));
    }
    match ip_response(&body, public, keys, conn_id) {
        Ok(answer) => Ok((respond("200 OK").body(JSON, answer.json), Some(answer.note))),
        Err((status, message)) => refuse(status, &message),
    }
}

/// True for `application/json`, with or without parameters such as charset.
fn is_json(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .is_some_and(|t| t.trim().eq_ignore_ascii_case(JSON))
}

fn error_body(msg: &str) -> String {
    serde_json::json!({ "error": [msg] }).to_string()
}

/// A successful `/ip` answer.
pub struct IpAnswer {
    pub json: String,
    /// Detail for the log line.
    pub note: String,
}

/// Status line and message of an error answer.
pub type IpError = (&'static str, String);

fn bad_request(msg: impl Into<String>) -> IpError {
    ("400 Bad Request", msg.into())
}

/// Build the answer for request `body` from a client at `public`.
///
/// The request may carry the speed-test `token` (`<v1>_#v2#<v2>` or plain
/// v1).  Without a token the answer is unsigned.  With a token, the v1 part
/// must be valid (HMAC and time window), otherwise the request is refused with
/// 403.  The key that validated it signs the answer, and `matching_ip` tells
/// whether the v2 part is valid for `public`, i.e. whether the control server
/// issued the token for the address this server sees.
pub fn ip_response(
    body: &[u8],
    public: IpAddr,
    keys: &[SecretKey],
    conn_id: usize,
) -> Result<IpAnswer, IpError> {
    if body.is_empty() {
        return Err(bad_request("Required request body is missing"));
    }
    let req: Value = serde_json::from_slice(body)
        .map_err(|e| bad_request(format!("Invalid request format: {e}")))?;
    let obj = req
        .as_object()
        .ok_or_else(|| bad_request("Invalid request format: expected a JSON object"))?;

    // Like the control server (Jackson): null/missing/blank means "unknown",
    // scalars are coerced to strings, anything else is rejected.
    let local = match obj.get("client_ip_local") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(v @ (Value::Number(_) | Value::Bool(_))) => Some(v.to_string()),
        Some(_) => {
            return Err(bad_request(
                "Invalid request format: client_ip_local must be a string",
            ));
        }
    };
    // IPv4-mapped IPv6 addresses (as seen on dual-stack listeners) count as IPv4.
    let local = local
        .map(|s| s.parse::<IpAddr>().map(|ip| ip.to_canonical()))
        .transpose()
        .map_err(|_| bad_request("client_ip_local must be valid IP address"))?;

    let token = match obj.get("token") {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.as_str()),
        None | Some(Value::Null | Value::String(_)) => None,
        Some(_) => {
            return Err(bad_request(
                "Invalid request format: token must be a string",
            ));
        }
    };

    let public = public.to_canonical();
    let nat_type = nat_type(local, public);
    let v = if public.is_ipv4() { "4" } else { "6" };
    let mut json = format!(r#"{{"v":"{v}","ip":"{public}","nat_type":"{nat_type}""#);
    let mut note = nat_type;

    match token {
        None => note.push_str(", no token, unsigned"),
        Some(token) => {
            let checked = check_ip_token(token, keys, conn_id, public)
                .map_err(|rejected| ("403 Forbidden", token_error(&rejected)))?;
            // The v1 token starts with the open test UUID (without the "O" prefix).
            let uuid = parse_uuid(&checked.open_test_uuid).ok_or_else(|| {
                (
                    "403 Forbidden",
                    "invalid token: malformed open test UUID".to_string(),
                )
            })?;
            let signature = ip_signature(checked.key.key.as_bytes(), public, &uuid);
            json.push_str(&format!(
                r#","matching_ip":{},"signature":"{}""#,
                checked.matching_ip,
                B64.encode(signature),
            ));
            note.push_str(&format!(
                ", key '{}', matching_ip={}, signed",
                checked.key.label, checked.matching_ip
            ));
        }
    }
    json.push('}');

    Ok(IpAnswer { json, note })
}

/// Message for a token the `/ip` check refuses.
fn token_error(rejected: &TokenResult) -> String {
    match rejected {
        TokenResult::TooEarly { reason } | TokenResult::TooLate { reason } => {
            format!("invalid token: {reason}")
        }
        TokenResult::ParseError => "invalid token: malformed".into(),
        _ => "invalid token".into(),
    }
}

/// `HMAC-SHA256(key, ip16 ‖ uuid16)`, where `ip16` is the address as
/// IPv6 (IPv4 as IPv4-mapped `::ffff:a.b.c.d`, as in the v2 token) and
/// `uuid16` the 16 bytes of the open test UUID from the token.  No salt is
/// needed: the open test UUID is random and unique per test.
fn ip_signature(key: &[u8], ip: IpAddr, open_test_uuid: &[u8; 16]) -> [u8; 32] {
    let ip16 = match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(&ip16);
    mac.update(open_test_uuid);
    mac.finalize().into_bytes().into()
}

/// Parse a UUID in canonical form (`8-4-4-4-12` hex digits) into its 16 bytes.
fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 36 || [8, 13, 18, 23].iter().any(|&i| b[i] != b'-') {
        return None;
    }
    let hex: Vec<u8> = b.iter().copied().filter(|&c| c != b'-').collect();
    if hex.len() != 32 || !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, pair) in hex.chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// NAT classification, identical to the control server's
/// `HelperFunctions.getNatType`.
fn nat_type(local: Option<IpAddr>, public: IpAddr) -> String {
    let version = |ip: &IpAddr| if ip.is_ipv4() { "ipv4" } else { "ipv6" };
    let scope = |ip: &IpAddr| if is_ip_local(ip) { "local" } else { "public" };

    let Some(local) = local else {
        return format!("is_{}", version(&public));
    };
    if local == public {
        format!("no_nat_{}", version(&public))
    } else if local.is_ipv4() == public.is_ipv4() {
        format!(
            "nat_{}_to_{}_{}",
            scope(&local),
            scope(&public),
            version(&public)
        )
    } else {
        format!(
            "nat_{}_to_{}_{}",
            version(&local),
            scope(&public),
            version(&public)
        )
    }
}

/// Java's link-local || loopback || site-local, as used by the control server.
/// Note: site-local is the deprecated `fec0::/10` for IPv6, not ULA `fc00::/7`.
fn is_ip_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local() || v4.is_private(),
        IpAddr::V6(v6) => {
            let prefix = v6.segments()[0] & 0xffc0;
            v6.is_loopback() || prefix == 0xfe80 || prefix == 0xfec0
        }
    }
}
