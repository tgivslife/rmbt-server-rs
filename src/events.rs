// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

//! Structured per-connection event logging to a remote collector over UDP syslog
//! (RFC 5424), for ingestion into ELK.
//!
//! When a syslog collector is configured (`--syslog IP[:port]`), the
//! server emits one UDP datagram per connection event with RFC 5424 framing and a JSON
//! message body, e.g.:
//!
//! ```text
//! <134>1 2026-06-21T12:34:56.789Z host rmbt-server 4242 close - {"event":"close","conn":1,...}
//! ```
//!
//! Logstash parses the syslog envelope and the `json` filter turns the body into typed,
//! queryable fields. Sending is fire-and-forget (UDP, errors ignored) so logging never
//! blocks connection handling. Unlike the UDP-ping server, every connection is logged
//! (connections are comparatively low-frequency), so there is no rate limiting.
//!
//! Events per connection:
//! * `connect` — a connection was accepted (anonymised client, TLS or plain);
//! * `auth` — token validity: accepted / rejected / not-checked, with uuid, token type
//!   (v1/v2) and the matched secret label;
//! * `close` — the outcome: duration plus server-measured download/upload throughput and
//!   ping, and how the connection ended.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use crate::protocol::greeting::Greeting;

const APP_NAME: &str = "rmbt-server";
/// Syslog facility `local0`.
const FACILITY: u32 = 16;

// RFC 5424 severities.
const SEV_ERR: u8 = 3;
const SEV_NOTICE: u8 = 5;
const SEV_INFO: u8 = 6;

/// Server-measured accounting for one connection, populated by the command handlers
/// and reported in the `close` event. The RMBT server does not compute the client's
/// final "quality" result — only what it can observe: bytes/time and ping RTT.
#[derive(Debug)]
pub struct ConnStats {
    pub download_bytes: u64,
    pub download_ns: u128,
    pub upload_bytes: u64,
    pub upload_ns: u128,
    pub ping_count: u32,
    pub ping_min_ns: u128,
    pub ping_max_ns: u128,
    /// Number of test commands (GETTIME/GETCHUNKS/PUT/PUTNORESULT/PING) processed.
    pub commands: u32,
}

impl ConnStats {
    pub fn new() -> Self {
        Self {
            download_bytes: 0,
            download_ns: 0,
            upload_bytes: 0,
            upload_ns: 0,
            ping_count: 0,
            ping_min_ns: u128::MAX,
            ping_max_ns: 0,
            commands: 0,
        }
    }

    pub fn add_download(&mut self, bytes: u64, ns: u128) {
        self.download_bytes += bytes;
        self.download_ns += ns;
    }

    pub fn add_upload(&mut self, bytes: u64, ns: u128) {
        self.upload_bytes += bytes;
        self.upload_ns += ns;
    }

    pub fn add_ping(&mut self, ns: u128) {
        self.ping_count += 1;
        if ns < self.ping_min_ns {
            self.ping_min_ns = ns;
        }
        if ns > self.ping_max_ns {
            self.ping_max_ns = ns;
        }
    }
}

impl Default for ConnStats {
    fn default() -> Self {
        Self::new()
    }
}

/// Sends structured events to a syslog collector over UDP.
pub struct EventSink {
    socket: UdpSocket,
    hostname: String,
    procid: u32,
}

impl EventSink {
    /// Connects a UDP socket to `target` so events can be sent with `send`.
    /// The local socket family matches the target (IPv4 or IPv6).
    pub fn new(target: SocketAddr) -> io::Result<Self> {
        let local: IpAddr = if target.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let socket = UdpSocket::bind((local, 0))?;
        socket.connect(target)?;
        Ok(Self {
            socket,
            hostname: hostname(),
            procid: std::process::id(),
        })
    }

    /// One-time startup event describing the running server.
    pub fn startup(&self, workers: usize, tcp_listeners: usize, tls_listeners: usize) {
        self.emit(
            SEV_INFO,
            "lifecycle",
            Json::new()
                .str("event", "startup")
                .str("version", env!("RMBT_SERVER_VERSION"))
                .int("workers", workers as u64)
                .int("tcp_listeners", tcp_listeners as u64)
                .int("tls_listeners", tls_listeners as u64),
        );
    }

    /// An operational error (rare). `context` is a short location tag.
    pub fn error(&self, context: &str, message: &str) {
        self.emit(
            SEV_ERR,
            "error",
            Json::new()
                .str("event", "error")
                .str("context", context)
                .str("message", message),
        );
    }

    /// Builds the RFC 5424 frame and sends it. Fire-and-forget: errors are ignored.
    fn emit(&self, severity: u8, msgid: &str, body: Json) {
        let body = body.done();
        let pri = FACILITY * 8 + u32::from(severity);
        let ts = jiff::Timestamp::now().strftime("%Y-%m-%dT%H:%M:%S%.3fZ");
        let frame = format!(
            "<{pri}>1 {ts} {} {APP_NAME} {} {msgid} - {body}",
            self.hostname, self.procid,
        );
        let _ = self.socket.send(frame.as_bytes());
    }
}

/// What tells a connection apart in the log and in the events, and where its events go.
pub struct ConnInfo {
    /// Counts all connections.
    pub id: usize,
    /// The client's address, in full only with `--log-full-ip`.
    pub client: String,
    pub tls: bool,
    /// `None` without a collector: then nothing is sent.
    pub sink: Option<Arc<EventSink>>,
}

/// What became of a client's token.
#[derive(Clone, Copy)]
pub enum AuthResult<'a> {
    /// `label` is that of the secret key that signed it.
    Accepted { label: &'a str },
    /// `reason` is a short code.
    Rejected { reason: &'a str },
    /// The server runs with `--no-token-check`.
    NotChecked,
}

impl ConnInfo {
    /// The connection was accepted.
    pub fn report_connect(&self) {
        self.emit(SEV_INFO, "connect", |event| {
            event.str("client", &self.client).bool("tls", self.tls)
        });
    }

    /// The client has sent a token.
    pub fn report_auth(&self, uuid: &str, token_type: &str, result: AuthResult) {
        let severity = match result {
            AuthResult::Rejected { .. } => SEV_NOTICE,
            _ => SEV_INFO,
        };
        self.emit(severity, "auth", |event| {
            let event = event
                .str("client", &self.client)
                .str("uuid", uuid)
                .str("token", token_type);
            match result {
                AuthResult::Accepted { label } => {
                    event.str("result", "accepted").str("secret", label)
                }
                AuthResult::Rejected { reason } => {
                    event.str("result", "rejected").str("reason", reason)
                }
                AuthResult::NotChecked => event.str("result", "not_checked"),
            }
        });
    }

    /// The connection is closed. `greeting` is there if the client got that far; `end` describes
    /// how it terminated (`quit` | `disconnect` | `error` | `auth_failed` | `tls_failed` | ...).
    pub fn report_close(
        &self,
        greeting: Option<&Greeting>,
        duration: Duration,
        stats: &ConnStats,
        end: &str,
    ) {
        let (uuid, token_type, label) = match greeting {
            Some(g) => (g.uuid.as_str(), g.token_type, g.label.as_str()),
            None => ("", "", ""),
        };
        self.emit(SEV_INFO, "close", |event| {
            let mut event = event
                .str("uuid", uuid)
                .str("token", token_type)
                .str("secret", label)
                .bool("tls", self.tls)
                .str("end", end)
                .float("duration_ms", duration.as_secs_f64() * 1000.0)
                .int("commands", u64::from(stats.commands));
            if stats.download_bytes > 0 {
                event = event
                    .int("dl_bytes", stats.download_bytes)
                    .float("dl_ms", ns_to_ms(stats.download_ns))
                    .float("dl_mbps", mbps(stats.download_bytes, stats.download_ns));
            }
            if stats.upload_bytes > 0 {
                event = event
                    .int("ul_bytes", stats.upload_bytes)
                    .float("ul_ms", ns_to_ms(stats.upload_ns))
                    .float("ul_mbps", mbps(stats.upload_bytes, stats.upload_ns));
            }
            if stats.ping_count > 0 {
                event = event
                    .int("ping_count", u64::from(stats.ping_count))
                    .float("ping_min_ms", ns_to_ms(stats.ping_min_ns))
                    .float("ping_max_ms", ns_to_ms(stats.ping_max_ns));
            }
            event
        });
    }

    /// Send an event of this connection, if there is a collector.
    fn emit(&self, severity: u8, name: &str, fields: impl FnOnce(Json) -> Json) {
        if let Some(sink) = &self.sink {
            let event = Json::new().str("event", name).int("conn", self.id as u64);
            sink.emit(severity, name, fields(event));
        }
    }
}

/// The name of this machine; `-` (RFC 5424 NILVALUE) when unknown. `HOSTNAME` comes first, as it
/// can be set on purpose. Containers have it, but systemd and shells do not pass it on.
fn hostname() -> String {
    let not_empty = |name: String| Some(name.trim().to_string()).filter(|name| !name.is_empty());
    let variable = |key| std::env::var(key).ok().and_then(not_empty);
    let from_linux = || std::fs::read_to_string("/proc/sys/kernel/hostname").ok();
    variable("HOSTNAME")
        .or_else(|| variable("COMPUTERNAME")) // Windows
        .or_else(|| from_linux().and_then(not_empty))
        .unwrap_or_else(|| "-".to_string())
}

#[expect(clippy::cast_precision_loss, reason = "logged with 3 decimals")]
fn ns_to_ms(ns: u128) -> f64 {
    ns as f64 / 1_000_000.0
}

/// Throughput in megabits per second from a byte count and a nanosecond duration.
#[expect(clippy::cast_precision_loss, reason = "logged with 3 decimals")]
fn mbps(bytes: u64, ns: u128) -> f64 {
    if ns == 0 {
        return 0.0;
    }
    (bytes as f64 * 8.0) / (ns as f64 / 1_000_000_000.0) / 1_000_000.0
}

/// Appends `s` to `out` with JSON string escaping.
fn json_escape(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
}

/// A minimal JSON object builder for the small, server-controlled event payloads.
struct Json(String);

impl Json {
    fn new() -> Self {
        Self(String::from("{"))
    }

    fn sep(&mut self) {
        if !self.0.ends_with('{') {
            self.0.push(',');
        }
    }

    fn key(&mut self, k: &str) {
        self.0.push('"');
        json_escape(k, &mut self.0);
        self.0.push_str("\":");
    }

    fn str(mut self, k: &str, v: &str) -> Self {
        self.sep();
        self.key(k);
        self.0.push('"');
        json_escape(v, &mut self.0);
        self.0.push('"');
        self
    }

    fn int(mut self, k: &str, v: u64) -> Self {
        self.sep();
        self.key(k);
        self.0.push_str(&v.to_string());
        self
    }

    fn bool(mut self, k: &str, v: bool) -> Self {
        self.sep();
        self.key(k);
        self.0.push_str(if v { "true" } else { "false" });
        self
    }

    fn float(mut self, k: &str, v: f64) -> Self {
        self.sep();
        self.key(k);
        self.0.push_str(&format!("{v:.3}"));
        self
    }

    fn done(mut self) -> String {
        self.0.push('}');
        self.0
    }
}
