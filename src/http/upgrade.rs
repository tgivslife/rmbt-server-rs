// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use log::debug;
use sha1::{Digest, Sha1};
use std::io::{self, Read};

use super::{Request, Response, ip, version};
use crate::config::SecretKey;
use crate::config::constants::GREETING;
use crate::events::ConnInfo;
use crate::stream::{Stream, Transport};

// RFC 6455 §1.3 magic suffix appended to Sec-WebSocket-Key before SHA-1.
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Outcome of the HTTP phase of a connection.
pub enum Upgrade {
    /// Upgraded to an RMBT stream (raw or WebSocket).
    Rmbt(Stream),
    /// A plain HTTP request to `/ip` was answered; carries a log summary.
    IpCheck(String),
    /// A plain HTTP request to `/version` was answered; carries a log summary.
    Version(String),
}

/// Detect the HTTP upgrade type, complete the handshake, and return a `Stream`.
///
/// Called for every new connection when the server operates in HTTP/WebSocket
/// mode (always, matching the C reference's `-w` behaviour which is now the
/// default).  Requests to `/ip` (any method) are answered by the IP check
/// instead, and requests to `/version` by the version endpoint.
///
/// `add_hsts` appends a `Strict-Transport-Security` header to the HTTP
/// responses; the caller sets it only for TLS connections when HSTS is enabled.
/// `keys` are the loaded secret keys, used to check the token of `/ip`
/// requests; `conn` has the address for its answer.
pub fn detect_and_upgrade(
    mut transport: Transport,
    add_hsts: bool,
    keys: &[SecretKey],
    conn: &ConnInfo,
) -> io::Result<Upgrade> {
    let request = Request::read(&mut transport)?;

    if request.is_tls() {
        // The client cannot read it, but its error then points to TLS and not to the network.
        let response = Response::new("400 Bad Request");
        let reason = "this is TLS, not HTTP";
        skip_tls_message(&mut transport);
        return Err(refuse(transport, &request, add_hsts, &response, reason));
    }
    if request.is_for("/ip") {
        let summary = ip::handle(&mut transport, &request, add_hsts, keys, conn)?;
        transport.close();
        return Ok(Upgrade::IpCheck(summary));
    }
    if request.is_for("/version") {
        let summary = version::handle(&mut transport, &request, add_hsts)?;
        transport.close();
        return Ok(Upgrade::Version(summary));
    }

    if request.method() != "GET" {
        let response = Response::new("405 Method Not Allowed");
        let reason = "expected HTTP GET";
        return Err(refuse(transport, &request, add_hsts, &response, reason));
    }

    // A list, with what the client likes best first. A version may follow a protocol's name.
    let protocol = request
        .headers("Upgrade")
        .flat_map(|list| list.split(','))
        .filter_map(|protocol| protocol.split('/').next())
        .map(|name| name.trim().to_ascii_lowercase())
        .find(|name| matches!(name.as_str(), "websocket" | "rmbt"));

    match protocol.as_deref() {
        Some("websocket") => websocket_handshake(transport, &request, add_hsts).map(Upgrade::Rmbt),
        // Plain RMBT: acknowledge the upgrade and continue without WS framing.
        Some(_) => {
            Response::switch_to("RMBT").send(&mut transport, add_hsts)?;
            Ok(Upgrade::Rmbt(Stream::raw(transport)))
        }
        None => {
            // Browser or health-check request with no Upgrade header.
            // Send 426 so the client gets a clean HTTP response instead of a
            // dangling TLS connection, then close.
            let version = GREETING.trim();
            let response = Response::new("426 Upgrade Required")
                .connection_header("Upgrade", "RMBT, websocket")
                .body("text/plain", format!("RMBT measurement server - {version}"));
            let reason = "no recognized Upgrade header (need 'websocket' or 'rmbt')";
            Err(refuse(transport, &request, add_hsts, &response, reason))
        }
    }
}

/// Read the rest of the first TLS message. With unread data, the end of the connection would be a
/// reset, and Windows clients would lose the answer.
fn skip_tls_message(transport: &mut Transport) {
    let mut header = [0; 4]; // version and length
    if transport.read_exact(&mut header).is_ok() {
        let length = u16::from_be_bytes([header[2], header[3]]);
        let _ = io::copy(&mut transport.take(length.into()), &mut io::sink());
    }
}

/// Answer a request that cannot be upgraded, and end the connection. Returns `reason` as an error.
fn refuse(
    mut transport: Transport,
    request: &Request,
    add_hsts: bool,
    response: &Response,
    reason: &str,
) -> io::Error {
    debug!("{reason}; request: {}", request.text());
    let _ = response.send(&mut transport, add_hsts);
    transport.close();
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// Complete the RFC 6455 WebSocket opening handshake.
///
/// We implement the handshake directly (parse Sec-WebSocket-Key, compute
/// Sec-WebSocket-Accept via SHA-1, send the HTTP 101 response) rather than
/// using tungstenite's `accept()` so that we control when we read vs. write
/// and can reuse the transport we already hold.
fn websocket_handshake(
    mut transport: Transport,
    request: &Request,
    add_hsts: bool,
) -> io::Result<Stream> {
    let Some(key) = request.header("Sec-WebSocket-Key") else {
        let response = Response::new("400 Bad Request")
            .body("text/plain", "Sec-WebSocket-Key is missing".to_string());
        let reason = "missing Sec-WebSocket-Key";
        return Err(refuse(transport, request, add_hsts, &response, reason));
    };

    // Compute Sec-WebSocket-Accept = base64(SHA1(key + WS_GUID)).
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID);
    let accept = B64.encode(hasher.finalize());

    Response::switch_to("websocket")
        .connection_header("Sec-WebSocket-Accept", &accept)
        .send(&mut transport, add_hsts)?;

    Ok(Stream::websocket(transport))
}
