// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

//! One connection, from the TLS handshake to its `close` event.

use log::{debug, error, info};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;

use super::Shared;
use super::address_limit::Counted;
use crate::events::{ConnInfo, ConnStats};
use crate::http::{Upgrade, detect_and_upgrade};
use crate::protocol::{
    commands::run_commands,
    greeting::{Greeting, run_greeting},
};
use crate::stream::{Stream, Tcp, Transport};

/// Why a connection ended, as its `close` event has it.
type EndReason = &'static str;

/// What the `close` event reports, filled in as the session goes on.
#[derive(Default)]
struct Outcome {
    /// Set once the token is accepted.
    greeting: Option<Greeting>,
    stats: ConnStats,
}

/// Serve the client until one side ends the connection. However that happens, there is exactly
/// one `close` event.
pub(super) fn serve(conn: &ConnInfo, tcp: Tcp, shared: &Shared, login: Counted) {
    info!("[conn {}] connection from {}", conn.id, conn.client);
    conn.report_connect();

    let start = Instant::now();
    tcp.set_time_limit(Some(shared.config.login_limit));
    let mut outcome = Outcome::default();
    let end = catch_panic(conn.id, || session(conn, &tcp, shared, login, &mut outcome));
    if end == "timeout" {
        // Otherwise the system keeps up to 4 MB for minutes, even if the client is gone. Not when
        // only the goodbye took too long: it may have to be sent again.
        tcp.drop_unsent();
    }
    drop(tcp); // closes the connection

    let Outcome { greeting, stats } = &outcome;
    conn.report_close(greeting.as_ref(), start.elapsed(), stats, end);
    match greeting {
        Some(g) => info!(
            "[conn {}] closing connection; uuid={} ({end})",
            conn.id, g.uuid
        ),
        // Keep the closing line at the same level as the reason it reports: a
        // pre-upgrade disconnect is DEBUG, everything else stays INFO.
        None if end == "upgrade_disconnect" => {
            debug!("[conn {}] closing connection ({end})", conn.id);
        }
        None => info!("[conn {}] closing connection ({end})", conn.id),
    }
}

/// Run the session of a connection and return its end reason. A panic, which is always a bug
/// in the server, ends only this connection and not the worker.
pub fn catch_panic(conn_id: usize, session: impl FnOnce() -> &'static str) -> &'static str {
    // Unwind safe: what the session has changed so far is only reported, nothing relies on it.
    catch_unwind(AssertUnwindSafe(session)).unwrap_or_else(|_| {
        // What happened, and where, is on stderr already.
        error!("[conn {conn_id}] the session panicked");
        "panic"
    })
}

/// A connection from its first byte to the goodbye. Returns the reason why it ended.
fn session(
    conn: &ConnInfo,
    tcp: &Tcp,
    shared: &Shared,
    login: Counted,
    outcome: &mut Outcome,
) -> EndReason {
    // If the server ended it, that is the reason, whatever the stages made of it.
    let reason = |end| tcp.end_reason().unwrap_or(end);
    let mut stream = match open_stream(conn, tcp, shared) {
        Ok(stream) => stream,
        Err(end) => return reason(end),
    };
    let end = measure(conn, tcp, &mut stream, shared, login, outcome);
    let end = reason(end.err().unwrap_or("quit"));
    // Only now, as the time limit of the goodbye is not why the connection ended. There is no
    // waiting for clients without a valid token, which could hold workers that way.
    stream.close(outcome.greeting.is_some());
    end
}

/// The stages until the client can talk to the server. Each one returns what the next one needs,
/// or the reason why the connection ends. The same below.
fn open_stream(conn: &ConnInfo, tcp: &Tcp, shared: &Shared) -> Result<Stream, EndReason> {
    set_timeouts(conn, tcp, shared)?;
    let transport = open_transport(conn, tcp, shared)?;
    upgrade(conn, transport, shared)
}

/// The stages from the greeting to `QUIT`.
fn measure(
    conn: &ConnInfo,
    tcp: &Tcp,
    stream: &mut Stream,
    shared: &Shared,
    login: Counted,
    outcome: &mut Outcome,
) -> Result<(), EndReason> {
    let greeting = greet(conn, stream, shared, || {
        tcp.set_time_limit(None);
        drop(login);
    })?;
    // Kept outside, as the event needs it even if the commands panic.
    let uuid = &outcome.greeting.insert(greeting).uuid;
    serve_commands(conn, stream, uuid, shared, &mut outcome.stats)
}

/// Apply socket-level I/O timeout (mirrors C's `SO_RCVTIMEO`/`SO_SNDTIMEO`).
fn set_timeouts(conn: &ConnInfo, tcp: &Tcp, shared: &Shared) -> Result<(), EndReason> {
    let timeout = Some(shared.config.socket_timeout);
    let socket = tcp.socket();
    socket
        .set_read_timeout(timeout)
        .and(socket.set_write_timeout(timeout))
        .map_err(|e| {
            error!("[conn {}] failed to set socket timeout: {e}", conn.id);
            "timeout_setup_failed"
        })
}

/// Plain, or TLS after its handshake.
fn open_transport(conn: &ConnInfo, tcp: &Tcp, shared: &Shared) -> Result<Transport, EndReason> {
    if !conn.tls {
        return Ok(Transport::plain(tcp.clone()));
    }
    let Some(tls) = &shared.tls else {
        error!("[conn {}] TLS connection on non-TLS worker", conn.id);
        return Err("no_tls_worker");
    };
    Transport::tls(tcp.clone(), tls.clone()).map_err(|e| {
        if is_client_disconnect(&e) {
            // As routine as a client that leaves after the handshake, see below.
            debug!(
                "[conn {}] client disconnected during TLS handshake: {e}",
                conn.id
            );
            "upgrade_disconnect"
        } else {
            // Not an error of the server: any client can cause it.
            info!("[conn {}] TLS handshake failed: {e}", conn.id);
            "tls_failed"
        }
    })
}

/// Perform the HTTP upgrade (WebSocket or plain RMBT), or answer `/ip` or `/version`.
fn upgrade(conn: &ConnInfo, transport: Transport, shared: &Shared) -> Result<Stream, EndReason> {
    // HSTS is only meaningful over TLS, so it is offered only on TLS connections and only
    // when enabled.
    let add_hsts = conn.tls && shared.config.hsts;
    match detect_and_upgrade(transport, add_hsts, &shared.keys, conn) {
        Ok(Upgrade::Rmbt(stream)) => {
            debug!("[conn {}] upgraded to {}", conn.id, stream.kind_name());
            Ok(stream)
        }
        Ok(Upgrade::IpCheck(summary)) => {
            info!("[conn {}] ip check {summary}", conn.id);
            Err("ip_check")
        }
        Ok(Upgrade::Version(summary)) => {
            info!("[conn {}] version {summary}", conn.id);
            Err("version")
        }
        // A client that opens a socket (commonly a browser preconnect or a
        // spare connection), completes TLS, then closes before sending the
        // HTTP upgrade request is routine, not a protocol error — log it at
        // DEBUG. Genuine protocol violations stay at INFO.
        Err(e) if is_client_disconnect(&e) => {
            debug!("[conn {}] client disconnected before upgrade: {e}", conn.id);
            Err("upgrade_disconnect")
        }
        Err(e) => {
            info!("[conn {}] upgrade failed: {e}", conn.id);
            Err("upgrade_failed")
        }
    }
}

/// Greeting and token validation, which sends the `auth` event.
fn greet(
    conn: &ConnInfo,
    stream: &mut Stream,
    shared: &Shared,
    token_sent: impl FnOnce(),
) -> Result<Greeting, EndReason> {
    match run_greeting(stream, conn, &shared.config, &shared.keys, token_sent) {
        Ok(Some(greeting)) => Ok(greeting),
        Ok(None) => Err("quit"),
        Err(e) if is_client_disconnect(&e) => {
            info!(
                "[conn {}] client disconnected during the greeting: {e}",
                conn.id
            );
            Err("disconnect")
        }
        Err(e) => {
            info!("[conn {}] greeting failed: {e}", conn.id);
            Err("auth_failed")
        }
    }
}

/// The measurement: all commands until `QUIT`.
fn serve_commands(
    conn: &ConnInfo,
    stream: &mut Stream,
    uuid: &str,
    shared: &Shared,
    stats: &mut ConnStats,
) -> Result<(), EndReason> {
    run_commands(stream, conn.id, uuid, &shared.config, stats).map_err(|e| {
        // Ordinary client-initiated closes are normal, not errors.
        if is_client_disconnect(&e) {
            "disconnect"
        } else {
            debug!("[conn {}] command loop ended: {e}", conn.id);
            "error"
        }
    })
}

/// True for I/O errors that mean the peer simply went away: an abrupt RST
/// (`ConnectionReset`/`Aborted`), a clean EOF (our `read_line` maps a 0-byte read to
/// `UnexpectedEof`), a TLS peer hanging up without `close_notify` (also `UnexpectedEof`), or a
/// write to a gone peer (`BrokenPipe`).
fn is_client_disconnect(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

/// Client address for logs and events: the full IP only when explicitly enabled, otherwise
/// the anonymised form (last octet for IPv4, everything past /48 for IPv6 dropped).
pub(super) fn client_name(addr: &SocketAddr, full: bool) -> String {
    if full {
        addr.ip().to_string()
    } else {
        anonymise_addr(addr)
    }
}

/// Truncate an address to avoid storing personal data in logs: the last
/// octet for IPv4 (keeping a /24), or everything past the first 48 bits for
/// IPv6 (keeping a /48, the usual site-allocation boundary) — identical to
/// the C reference's behaviour.
pub fn anonymise_addr(addr: &SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.*", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:*", s[0], s[1], s[2])
        }
    }
}
