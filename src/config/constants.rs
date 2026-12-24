// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

// Protocol constants matching the RMBT specification and the C reference (config.h).

use std::sync::LazyLock;

/// Version string sent to clients in the greeting line.
///
/// The version is resolved at build time (see `build.rs`): "0.0.0-dev" for
/// untagged builds, the git tag for release builds.
pub const GREETING: &str = concat!("RMBTv", env!("RMBT_SERVER_VERSION"), "\n");

/// Default TLS listen port, used for the `[::]` and `0.0.0.0` listeners when
/// no `-L` address is given on the command line.
pub const DEFAULT_TLS_PORT: u16 = 443;

/// HSTS response header line sent on TLS connections when `--hsts` is enabled.
/// Modelled on the header served by www.netztest.at (`max-age=31536000`, one
/// year), but scoped to this host only — `includeSubDomains` (and therefore
/// `preload`, which requires it) are intentionally omitted.
pub const HSTS_HEADER: &str = "Strict-Transport-Security: max-age=31536000\r\n";

/// Default chunk size for download/upload tests (4 KiB).
pub const CHUNK_SIZE: usize = 4096;

/// Minimum chunk size a client may request.
pub const MIN_CHUNK_SIZE: u32 = 4096;

/// Maximum chunk size a client may request (4 MiB).
pub const MAX_CHUNK_SIZE: u32 = 4_194_304;

/// Maximum number of chunks for a GETCHUNKS command (~1.2 GiB at 4 KiB).
pub const MAX_CHUNKS: u32 = 300_000;

/// Maximum duration in seconds for a GETTIME command.
pub const MAX_SECONDS: u32 = 30;

/// Maximum length of a single protocol text line (bytes).
pub const MAX_LINE_LENGTH: usize = 1024;

/// Per-socket I/O inactivity timeout (seconds) — applied as `SO_RCVTIMEO`/`SO_SNDTIMEO`.
///
/// This is a per-read/write inactivity bound, not a total-session deadline: for those see
/// `LOGIN_LIMIT_SECS` and `UPLOAD_LIMIT_SECS`. It could
/// be lowered (e.g. to 10s) to tighten the slow-client / slowloris worker-hold window;
/// the trade-off is that very slow but legitimate links get less headroom (a single
/// blocking download write or upload chunk must then complete within the shorter
/// window), so it is left at the reference value of 30s.
pub const SOCKET_TIMEOUT_SECS: u64 = 30;

/// How long a client may take until it has sent its token, or for a whole `/ip` or `/version`
/// request. The time starts when a worker takes the connection, not while it is in the queue.
pub const LOGIN_LIMIT_SECS: u64 = 30;

/// How long one upload may take.
pub const UPLOAD_LIMIT_SECS: u64 = 60;

/// How many connections may wait for a free worker, for each worker there is.
pub const QUEUE_PER_WORKER: usize = 8;

/// The most that may wait, however many workers there are. The queue is allocated at the start.
pub const MAX_QUEUE: usize = 4096;

/// How long open connections may go on once the server is told to stop. By default `docker
/// stop` waits ten seconds before it kills the server, which needs the rest of that time to
/// end and report the remaining connections. Where Docker waits less, set `--stop-timeout`.
pub const STOP_GRACE_SECS: u64 = 8;

/// Token time window: how many seconds early a client may connect.
/// The server will sleep until the token's `start_time` is reached.
pub const MAX_ACCEPT_EARLY: i64 = 20;

/// Token time window: how many seconds late a client may still connect.
pub const MAX_ACCEPT_LATE: i64 = 90;

// ─── Pre-allocated random chunk buffers ──────────────────────────────────────
//
// Download tests send random-filled byte slices. We pre-allocate one buffer at
// MAX_CHUNK_SIZE filled with pseudo-random bytes and serve slices from it so
// that handler code never allocates on the hot path.
//
// RMBT last-byte convention:
//   0x00 → non-terminal chunk (more data follows)
//   0xFF → terminal chunk     (end of this transfer)

/// A `MAX_CHUNK_SIZE` buffer of pseudo-random bytes used for all downloads.
/// The last byte is always overwritten per-chunk to 0x00 or 0xFF.
pub static RANDOM_CHUNK: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut buf = vec![0u8; MAX_CHUNK_SIZE as usize];
    fastrand::fill(&mut buf);
    buf
});
