// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use log::LevelFilter;
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use constants::{
    LOGIN_LIMIT_SECS, MAX_QUEUE, MEASUREMENT_LIMIT_SECS, QUEUE_PER_WORKER, SOCKET_TIMEOUT_SECS,
    UPLOAD_LIMIT_SECS,
};

pub mod constants;
pub mod parser;

/// A single HMAC secret key loaded from the `secret.key` file.
/// The C reference supports multiple keys (for key rotation) each with a label
/// that is printed in logs when that key successfully validates a token.
#[derive(Clone)]
pub struct SecretKey {
    /// The raw key bytes, for HMAC-SHA1 and HMAC-SHA256.
    pub key: String,
    /// Human-readable label printed in logs on successful validation.
    pub label: String,
}

/// Without the key, so that it cannot get into a log by accident.
impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("SecretKey")
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

/// Runtime configuration, built entirely from command-line arguments.
#[derive(Debug, Clone)]
#[expect(clippy::struct_excessive_bools, reason = "one for each on/off option")]
pub struct Config {
    // ── TLS certificate paths ─────────────────────────────────────────────────
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    /// When true, restrict TLS to version 1.3; reject TLS 1.2.
    /// Default false (TLS 1.2 and 1.3 both accepted).
    pub tls13_only: bool,
    /// When true, send an HSTS (Strict-Transport-Security) header on HTTP
    /// responses over TLS connections. Default false.
    pub hsts: bool,

    // ── Worker threads ────────────────────────────────────────────────────────
    /// Number of worker threads in the connection handler pool.
    pub num_workers: usize,
    /// How many workers one address may hold with connections that have not logged in yet. `None`
    /// for a part of them, see `WORKERS_PER_LOGIN`; 0 for any number, also in the queue.
    pub logins_per_address: Option<usize>,

    // ── Time limits, without a command-line option ────────────────────────────
    /// See `LOGIN_LIMIT_SECS`.
    pub login_limit: Duration,
    /// See `UPLOAD_LIMIT_SECS`.
    pub upload_limit: Duration,
    /// See `MEASUREMENT_LIMIT_SECS`.
    pub measurement_limit: Duration,
    /// See `SOCKET_TIMEOUT_SECS`.
    pub socket_timeout: Duration,

    // ── Token authentication ──────────────────────────────────────────────────
    /// Path to the secret.key file (multi-key, one per line).
    pub secret_key_path: String,
    /// When false, measurement tokens are accepted without HMAC verification.
    /// Useful for testing. Mirrors C's `CHECK_TOKEN` constant.  Does not apply
    /// to `/ip`, which always checks the token it is given.
    pub check_token: bool,
    /// When true, only v2 tokens (SHA256, open-rmbt-udp-ping schema, bound to source
    /// IP + time) are accepted; legacy v1 tokens are rejected.
    pub v2_only: bool,

    // ── Logging ───────────────────────────────────────────────────────────────
    pub log_level: LevelFilter,
    /// Collector address for UDP syslog event logging (per-connection events for ELK).
    /// `None` disables remote event logging.
    pub syslog_target: Option<SocketAddr>,
    /// Log the full client IP instead of the anonymised form (last octet for IPv4,
    /// everything past /48 for IPv6 dropped).
    /// Off by default to avoid storing personal data; affects both local logs and events.
    pub log_full_ip: bool,
}

impl Config {
    /// How many connections may wait for a free worker.
    pub fn queue_length(&self) -> usize {
        self.num_workers
            .saturating_mul(QUEUE_PER_WORKER)
            .min(MAX_QUEUE)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            cert_path: None,
            key_path: None,
            tls13_only: false,
            hsts: false,
            num_workers: 200,
            logins_per_address: None,
            login_limit: Duration::from_secs(LOGIN_LIMIT_SECS),
            upload_limit: Duration::from_secs(UPLOAD_LIMIT_SECS),
            measurement_limit: Duration::from_secs(MEASUREMENT_LIMIT_SECS),
            socket_timeout: Duration::from_secs(SOCKET_TIMEOUT_SECS),
            secret_key_path: "secret.key".to_string(),
            check_token: true,
            v2_only: false,
            log_level: LevelFilter::Off,
            syslog_target: None,
            log_full_ip: false,
        }
    }
}
