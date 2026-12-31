// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

// Protocol constants matching the RMBT specification and the C reference (config.h).

/// The first line that a client gets. It has the version of open-rmbt-server whose protocol this
/// is, not the version of this program: RTR's web client uses chunks of more than 4 KiB only if it
/// starts with `RMBTv1.`, and measures too little on fast lines otherwise.
pub const GREETING: &str = "RMBTv1.10.1\n";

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

/// The most that is read from a connection at once, and kept of an upload.
pub const READ_BUFFER_SIZE: usize = 64 * 1024;

/// The most that a download hands over in one write, unless a single chunk is larger.
pub const MAX_WRITE_SIZE: usize = 64 * 1024;

/// The most that the head of a WebSocket message from the server takes.
pub const MAX_HEAD_SIZE: usize = 10;

/// Maximum number of chunks for a GETCHUNKS command (~1.2 GiB at 4 KiB).
pub const MAX_CHUNKS: u32 = 300_000;

/// Maximum duration in seconds for a GETTIME command.
pub const MAX_SECONDS: u32 = 30;

/// Maximum length of a single protocol text line (bytes).
pub const MAX_LINE_LENGTH: usize = 1024;

/// Per-socket I/O inactivity timeout (seconds) — applied as `SO_RCVTIMEO`/`SO_SNDTIMEO`.
///
/// This is a per-read/write inactivity bound, not a total-session deadline: for those see
/// `LOGIN_LIMIT_SECS`, `UPLOAD_LIMIT_SECS` and `MEASUREMENT_LIMIT_SECS`. It could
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

/// How long a client may stay after its login, whatever it does. The longest download and the
/// longest upload together take 90 s, the measurements of RTR's clients up to about 30 s.
pub const MEASUREMENT_LIMIT_SECS: u64 = 300;

/// How long the server waits at the end for the closing message of a WebSocket client. A worker
/// is busy for that time.
pub const GOODBYE_LIMIT_SECS: u64 = 1;

/// One address may hold one of this many workers with connections that have not logged in yet.
pub const WORKERS_PER_LOGIN: usize = 4;

/// One of this many places in the queue stays free for others, however many one address wants.
pub const QUEUE_PER_OTHERS: usize = 4;

/// With few workers, one address may still have this many without a login and as many in the queue:
/// RTR's Java client measures with up to 20 connections.
pub const MIN_PER_ADDRESS: usize = 20;

/// How many connections may wait for a free worker, for each worker there is.
pub const QUEUE_PER_WORKER: usize = 8;

/// The most that may wait, however many workers there are. The queue is allocated at the start.
pub const MAX_QUEUE: usize = 4096;

/// How long open connections may go on once the server is told to stop. By default `docker
/// stop` waits ten seconds before it kills the server, which needs the rest of that time to
/// end and report the remaining connections. Where Docker waits less, set `--stop-timeout`.
pub const STOP_GRACE_SECS: u64 = 8;

/// The shortest secret key the server starts with.
pub const MIN_KEY_LENGTH: usize = 5;

/// Token time window: how many seconds early a client may connect.
/// The server will sleep until the token's `start_time` is reached.
pub const MAX_ACCEPT_EARLY: i64 = 20;

/// Token time window: how many seconds late a client may still connect.
pub const MAX_ACCEPT_LATE: i64 = 90;
