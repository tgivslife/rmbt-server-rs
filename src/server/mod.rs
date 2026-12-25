// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use anyhow::Context;
use log::{debug, error, info, warn};
use mio::net::TcpListener as MioListener;
use mio::{Events, Interest, Poll, Token};
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{
    Arc, Mutex, MutexGuard, PoisonError,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::config::constants::{MAX_QUEUE, QUEUE_PER_WORKER, SOCKET_TIMEOUT_SECS, STOP_GRACE_SECS};
use crate::config::parser::read_secret_keys;
use crate::config::{Config, SecretKey};
use crate::events::{ConnStats, EventSink};
use crate::http::{Upgrade, detect_and_upgrade};
use crate::protocol::{
    chunks,
    commands::run_commands,
    greeting::{Greeting, run_greeting},
};
use crate::stream::{Tcp, TcpHandle, Transport, canonical};
use crate::tls::build_tls_config;

/// A connection on its way from the accept loop to a worker thread.
struct Job {
    /// Counts all connections, to tell them apart in the log and the events.
    conn_id: usize,
    stream: TcpStream,
    addr: SocketAddr,
    is_tls: bool,
}

/// A worker thread as seen by the accept loop.
struct Worker {
    current: Arc<Current>,
    thread: JoinHandle<()>,
}

/// The connection a worker is serving, for ending it from outside.
#[derive(Default)]
struct Current(Mutex<CurrentState>);

#[derive(Default)]
struct CurrentState {
    tcp: TcpHandle,
    /// The worker must not serve any more connections.
    closed: bool,
}

impl Current {
    /// Called by the worker before it serves `tcp`. False if it must not.
    fn set(&self, tcp: &Tcp) -> bool {
        let mut state = self.lock();
        state.tcp = tcp.handle();
        !state.closed
    }

    fn is_open(&self) -> bool {
        self.lock().tcp.is_open()
    }

    fn end_if_overdue(&self) {
        self.lock().tcp.end_if_overdue();
    }

    /// End the connection, and keep the worker from serving another one. Returns false if
    /// there was none.
    fn close(&self) -> bool {
        let mut state = self.lock();
        state.closed = true;
        state.tcp.end("shutdown")
    }

    fn lock(&self) -> MutexGuard<'_, CurrentState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Shared state cloned into every worker thread.
#[derive(Clone)]
struct WorkerCtx {
    config: Arc<Config>,
    keys: Arc<Vec<SecretKey>>,
    tls_cfg: Option<Arc<rustls::ServerConfig>>,
    /// Optional structured-event logger; `None` when syslog is not configured.
    sink: Option<Arc<EventSink>>,
}

/// The top-level server object.
pub struct Server {
    shutdown: Arc<AtomicBool>,
    workers: Vec<Worker>,
    /// The queue that all workers take their next connection from.
    jobs: mpsc::SyncSender<Job>,
    log_full_ip: bool,
}

impl Server {
    /// Bind listeners, load secret keys, and start worker threads.
    /// Fails if any of it is not possible; nothing is reported here.
    pub fn new(
        config: Config,
        tcp_addrs: &[SocketAddr],
        tls_addrs: &[SocketAddr],
        sink: Option<Arc<EventSink>>,
    ) -> anyhow::Result<(Self, Vec<TcpListener>, Vec<TcpListener>)> {
        // ── Load secret keys ──────────────────────────────────────────────────
        // Keys are loaded even with --no-token-check: that flag only affects the
        // measurement, while /ip always verifies tokens and signs with them.
        let keys = match read_secret_keys(&config.secret_key_path) {
            Ok(keys) => keys,
            Err(e) if !config.check_token => {
                warn!("no secret keys loaded ({e}); /ip will refuse every token");
                Vec::new()
            }
            Err(e) => return Err(e.context("failed to load secret keys")),
        };
        if !config.check_token {
            info!("token checking disabled for the measurement (not for /ip)");
        }
        info!(
            "loaded {} secret key(s) from '{}'",
            keys.len(),
            config.secret_key_path
        );

        // ── Build TLS config ──────────────────────────────────────────────────
        let tls_cfg = if let (Some(cert), Some(key)) = (&config.cert_path, &config.key_path) {
            let tls_cfg = build_tls_config(cert, key, config.tls13_only)?;
            let versions = if config.tls13_only {
                "TLS1.3 only"
            } else {
                "TLS1.2+1.3"
            };
            info!("TLS configured (cert={cert}, key={key}, {versions})");
            Some(Arc::new(tls_cfg))
        } else {
            info!("no cert/key configured — TLS disabled");
            None
        };

        // ── Bind TCP listeners ────────────────────────────────────────────────
        let tls_addrs = if tls_cfg.is_some() { tls_addrs } else { &[] };
        // On Linux `[::]` takes IPv4 clients too. It has to leave them to `0.0.0.0` if that
        // is given for the same port, or the port is taken for the second of the two.
        let has_ipv4 = |port| {
            let ipv4 = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
            tcp_addrs.contains(&ipv4) || tls_addrs.contains(&ipv4)
        };
        let bind = |addr: &SocketAddr| {
            let ipv6_only = addr.ip() == Ipv6Addr::UNSPECIFIED && has_ipv4(addr.port());
            bind_listener(*addr, ipv6_only)
        };

        let mut tcp_listeners = Vec::new();
        for addr in tcp_addrs {
            let listener = bind(addr).with_context(|| format!("TCP bind on {addr} failed"))?;
            info!("TCP listening on {addr}");
            tcp_listeners.push(listener);
        }

        let mut tls_listeners = Vec::new();
        for addr in tls_addrs {
            let listener = bind(addr).with_context(|| format!("TLS bind on {addr} failed"))?;
            info!("TLS listening on {addr}");
            tls_listeners.push(listener);
        }

        if tcp_listeners.is_empty() && tls_listeners.is_empty() {
            anyhow::bail!("nothing to listen on: TCP needs -l, TLS needs -c and -k");
        }

        // ── Spawn worker thread pool ──────────────────────────────────────────
        chunks::prepare();
        let ctx = WorkerCtx {
            config: Arc::new(config),
            keys: Arc::new(keys),
            tls_cfg,
            sink,
        };

        let num_workers = ctx.config.num_workers;
        let log_full_ip = ctx.config.log_full_ip;
        let mut workers = Vec::new();
        let queue_length = num_workers.saturating_mul(QUEUE_PER_WORKER).min(MAX_QUEUE);
        let (jobs, queue) = mpsc::sync_channel::<Job>(queue_length);
        let queue = Arc::new(Mutex::new(queue));

        for id in 0..num_workers {
            let current = Arc::new(Current::default());

            let ctx2 = ctx.clone();
            let queue2 = queue.clone();
            let current2 = current.clone();

            let thread = thread::Builder::new()
                .name(format!("rmbt-worker-{id}"))
                .stack_size(2 * 1024 * 1024)
                .spawn(move || worker_loop(id, &queue2, &ctx2, &current2))
                .with_context(|| format!("cannot start worker thread {}", id + 1))?;
            workers.push(Worker { current, thread });
        }

        let shutdown = Arc::new(AtomicBool::new(false));
        let server = Self {
            shutdown,
            workers,
            jobs,
            log_full_ip,
        };
        Ok((server, tcp_listeners, tls_listeners))
    }

    /// Run the accept loop (blocking).  Puts connections into the queue for the
    /// workers.  Once the shutdown signal is set, it takes no new connections, lets the
    /// workers finish and returns.
    pub fn run(
        self,
        tcp_listeners: Vec<TcpListener>,
        tls_listeners: Vec<TcpListener>,
    ) -> io::Result<()> {
        // Collect and tag all listeners before converting to mio.
        let all_std: Vec<(TcpListener, bool)> = tcp_listeners
            .into_iter()
            .map(|l| (l, false))
            .chain(tls_listeners.into_iter().map(|l| (l, true)))
            .collect();

        // Convert to mio listeners.  mio requires non-blocking mode.
        let mut mio_listeners: Vec<(MioListener, bool)> = all_std
            .into_iter()
            .map(|(l, is_tls)| {
                l.set_nonblocking(true)?;
                Ok((MioListener::from_std(l), is_tls))
            })
            .collect::<io::Result<_>>()?;

        // Register all listeners with a mio Poll instance.
        // The thread will block in poll() until a connection arrives or the
        // 100 ms timeout expires (used to check the shutdown flag and the time limits).
        let mut poll = Poll::new()?;
        for (i, (listener, _)) in mio_listeners.iter_mut().enumerate() {
            poll.registry()
                .register(listener, Token(i), Interest::READABLE)?;
        }
        let mut events = Events::with_capacity(16);

        info!(
            "ready for connections ({} listener(s))",
            mio_listeners.len()
        );

        let mut conn_id = 0usize;
        let mut last_check = Instant::now();
        // The listeners whose last accept failed, which are tried again without an event: there
        // is only one for new connections, not for those that are waiting already.
        let mut failed = vec![false; mio_listeners.len()];

        loop {
            // Block until a connection arrives or the timeout for the checks fires.
            // A delivered signal (SIGINT/SIGTERM for shutdown) interrupts the
            // blocking poll() syscall with EINTR — that is not a failure: go on
            // to the shutdown-flag check below, which reacts to it.
            if let Err(e) = poll.poll(&mut events, Some(Duration::from_millis(100)))
                && e.kind() != io::ErrorKind::Interrupted
            {
                return Err(e);
            }

            if self.shutdown.load(Ordering::Relaxed) {
                break;
            }

            // Not more often than that, however many connections arrive.
            if last_check.elapsed() >= Duration::from_millis(100) {
                last_check = Instant::now();
                for worker in &self.workers {
                    worker.current.end_if_overdue();
                }
            }

            for (i, (listener, is_tls)) in mio_listeners.iter().enumerate() {
                let failed_before = mem::take(&mut failed[i]);
                if !failed_before && !events.iter().any(|event| event.token().0 == i) {
                    continue;
                }

                // Drain all pending connections on this listener before sleeping again.
                loop {
                    match listener.accept() {
                        Ok((mio_stream, addr)) => {
                            let addr = canonical(addr);
                            let client = client_name(&addr, self.log_full_ip);
                            let stream: TcpStream = std::net::TcpStream::from(mio_stream);
                            let _ = stream.set_nodelay(true);
                            // Accepted sockets are non-blocking (inherited from mio);
                            // worker threads use blocking I/O so we must reset it here.
                            if let Err(e) = stream.set_nonblocking(false) {
                                error!("set_nonblocking(false) failed for {client}: {e}");
                                continue;
                            }
                            debug!(
                                "accepted {} connection from {client}, port {}",
                                if *is_tls { "TLS" } else { "TCP" },
                                addr.port()
                            );

                            conn_id += 1;
                            let job = Job {
                                conn_id,
                                stream,
                                addr,
                                is_tls: *is_tls,
                            };
                            if self.jobs.try_send(job).is_err() {
                                warn!(
                                    "[conn {conn_id}] all workers busy — dropping connection from {client}"
                                );
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        // Such as too many open files. Until enough are closed it fails again
                        // and again, but is only logged once.
                        Err(e) => {
                            if !failed_before {
                                error!("accept error: {e}");
                            }
                            failed[i] = true;
                            break;
                        }
                    }
                }
            }
        }

        info!("shutdown signal received");
        // New clients are refused from here on, instead of waiting for an answer.
        drop(mio_listeners);
        // Without its sender, the queue ends once it is empty, and with it each worker.
        drop(self.jobs);
        stop_workers(&self.workers);
        Ok(())
    }

    pub fn shutdown_signal(&self) -> Arc<AtomicBool> {
        self.shutdown.clone()
    }
}

/// Let the workers finish the connections they have, and end those that take too long.
fn stop_workers(workers: &[Worker]) {
    let all_ended = |time| {
        let until = Instant::now() + time;
        while workers.iter().any(|w| !w.thread.is_finished()) {
            if Instant::now() >= until {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
        true
    };

    let open = workers.iter().filter(|w| w.current.is_open()).count();
    if open > 0 {
        info!("waiting up to {STOP_GRACE_SECS} s for {open} open connection(s)");
    }
    if all_ended(Duration::from_secs(STOP_GRACE_SECS)) {
        return;
    }
    let ended = workers.iter().filter(|w| w.current.close()).count();
    warn!("ended {ended} connection(s) that were still open");
    // They only have to log it.
    if !all_ended(Duration::from_secs(1)) {
        warn!("not all workers have stopped");
    }
}

// ─── Worker thread ────────────────────────────────────────────────────────────

fn worker_loop(id: usize, queue: &Mutex<mpsc::Receiver<Job>>, ctx: &WorkerCtx, current: &Current) {
    debug!("worker {id} started");

    loop {
        // One free worker waits for a connection, the others for this lock. A statement of
        // its own, so that the lock is released before the connection is served.
        let job = queue.lock().unwrap_or_else(PoisonError::into_inner).recv();
        let Ok(job) = job else {
            break; // the server stops
        };
        let tcp = Tcp::from(job.stream);
        if !current.set(&tcp) {
            break;
        }
        handle_connection(job.conn_id, tcp, job.addr, job.is_tls, ctx);
    }

    debug!("worker {id} stopped");
}

#[expect(clippy::too_many_lines, reason = "to be split with the server module")]
fn handle_connection(conn_id: usize, tcp: Tcp, addr: SocketAddr, is_tls: bool, ctx: &WorkerCtx) {
    let client = client_name(&addr, ctx.config.log_full_ip);
    info!("[conn {conn_id}] connection from {client}");

    let sink = ctx.sink.as_deref();
    if let Some(s) = sink {
        s.connect(conn_id, &client, is_tls);
    }

    let start = Instant::now();
    tcp.set_time_limit(Some(ctx.config.login_limit));
    let mut stats = ConnStats::new();
    // Token info, set once the greeting succeeds (used in the close event).
    let mut greeting: Option<Greeting> = None;

    // Run the whole session in a labelled block so there is exactly one close-event
    // emission, regardless of how/where the session ends. The block evaluates to a
    // short machine-readable "end" reason.
    let end_reason = catch_panic(conn_id, || 'session: {
        // Apply socket-level I/O timeout (mirrors C's SO_RCVTIMEO/SO_SNDTIMEO).
        let timeout = Some(Duration::from_secs(SOCKET_TIMEOUT_SECS));
        let socket = tcp.socket();
        if let Err(e) = socket
            .set_read_timeout(timeout)
            .and(socket.set_write_timeout(timeout))
        {
            error!("[conn {conn_id}] failed to set socket timeout: {e}");
            break 'session "timeout_setup_failed";
        }

        // Build transport (plain or TLS).
        let transport = if is_tls {
            if let Some(tls_cfg) = ctx.tls_cfg.as_ref() {
                match Transport::tls(tcp.clone(), tls_cfg.clone()) {
                    Ok(t) => t,
                    // As routine as a client that leaves after the handshake, see below.
                    Err(e) if is_client_disconnect(&e) => {
                        debug!("[conn {conn_id}] client disconnected during TLS handshake: {e}");
                        break 'session "upgrade_disconnect";
                    }
                    // Not an error of the server: any client can cause it.
                    Err(e) => {
                        info!("[conn {conn_id}] TLS handshake failed: {e}");
                        break 'session "tls_failed";
                    }
                }
            } else {
                error!("[conn {conn_id}] TLS connection on non-TLS worker");
                break 'session "no_tls_worker";
            }
        } else {
            Transport::plain(tcp.clone())
        };

        // Perform HTTP upgrade (WebSocket or plain RMBT). HSTS is only meaningful
        // over TLS, so it is offered only on TLS connections and only when enabled.
        let add_hsts = is_tls && ctx.config.hsts;
        let mut stream = match detect_and_upgrade(transport, add_hsts, &ctx.keys, conn_id) {
            Ok(Upgrade::Rmbt(s)) => s,
            Ok(Upgrade::IpCheck(summary)) => {
                info!("[conn {conn_id}] ip check {summary}");
                break 'session "ip_check";
            }
            Ok(Upgrade::Version(summary)) => {
                info!("[conn {conn_id}] version {summary}");
                break 'session "version";
            }
            // A client that opens a socket (commonly a browser preconnect or a
            // spare connection), completes TLS, then closes before sending the
            // HTTP upgrade request is routine, not a protocol error — log it at
            // DEBUG. Genuine protocol violations stay at INFO.
            Err(e) if is_client_disconnect(&e) => {
                debug!("[conn {conn_id}] client disconnected before upgrade: {e}");
                break 'session "upgrade_disconnect";
            }
            Err(e) => {
                info!("[conn {conn_id}] upgrade failed: {e}");
                break 'session "upgrade_failed";
            }
        };
        debug!("[conn {}] upgraded to {}", conn_id, stream.kind_name());

        // Greeting + token validation. The auth event (validity, uuid, token type,
        // secret label) is emitted inside run_greeting where the full context exists.
        let g = match run_greeting(&mut stream, conn_id, &ctx.config, &ctx.keys, sink, &client) {
            Ok(Some(g)) => g,
            Ok(None) => break 'session "quit",
            Err(e) if is_client_disconnect(&e) => {
                info!("[conn {conn_id}] client disconnected during the greeting: {e}");
                break 'session "disconnect";
            }
            Err(e) => {
                info!("[conn {conn_id}] greeting failed: {e}");
                break 'session "auth_failed";
            }
        };
        let uuid = g.uuid.clone();
        greeting = Some(g);

        // Main command loop.
        match run_commands(
            &mut stream,
            conn_id,
            &uuid,
            ctx.config.upload_limit,
            &mut stats,
        ) {
            Ok(()) => "quit",
            Err(e) => match e.kind() {
                // Ordinary client-initiated closes are normal, not errors: an abrupt
                // RST (ConnectionReset/Aborted), a clean EOF (our read_line maps a
                // 0-byte read to UnexpectedEof), a TLS peer hanging up without
                // close_notify (also UnexpectedEof), or a write to a gone peer
                // (BrokenPipe).
                io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::BrokenPipe => "disconnect",
                _ => {
                    debug!("[conn {conn_id}] command loop ended: {e}");
                    "error"
                }
            },
        }
    });
    // Whatever the session made of it, this is why it ended.
    let end_reason = tcp.end_reason().unwrap_or(end_reason);
    drop(tcp); // closes the connection

    if let Some(s) = sink {
        let (uuid, token, secret) = match &greeting {
            Some(g) => (g.uuid.as_str(), g.token_type, g.label.as_str()),
            None => ("", "", ""),
        };
        s.close(
            conn_id,
            uuid,
            token,
            secret,
            is_tls,
            start.elapsed(),
            &stats,
            end_reason,
        );
    }

    match &greeting {
        Some(g) => info!("[conn {}] closing connection; uuid={}", conn_id, g.uuid),
        // Keep the closing line at the same level as the reason it reports: a
        // pre-upgrade disconnect is DEBUG, everything else stays INFO.
        None if end_reason == "upgrade_disconnect" => {
            debug!("[conn {conn_id}] closing connection ({end_reason})");
        }
        None => info!("[conn {conn_id}] closing connection ({end_reason})"),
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

/// True for I/O errors that mean the peer simply went away — a preconnect or
/// spare socket closed, an RST, or a clean EOF — rather than a protocol error.
fn is_client_disconnect(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Client address for logs and events: the full IP only when explicitly enabled, otherwise
/// the anonymised form (last octet for IPv4, everything past /48 for IPv6 dropped).
fn client_name(addr: &SocketAddr, full: bool) -> String {
    if full {
        addr.ip().to_string()
    } else {
        anonymise_addr(addr)
    }
}

/// Bind a TCP listener on the given address, like `TcpListener::bind`. With `ipv6_only`,
/// `[::]` does not take IPv4 clients; without it the system decides.
fn bind_listener(addr: SocketAddr, ipv6_only: bool) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if cfg!(unix) {
        // A restarted server gets its port back at once. On Windows it does so anyway, and
        // the option would let another program take the port as well.
        socket.set_reuse_address(true)?;
    }
    if ipv6_only {
        socket.set_only_v6(true)?;
    }
    socket.bind(&addr.into())?;
    socket.listen(128)?;
    Ok(socket.into())
}

/// Truncate an address to avoid storing personal data in logs: the last
/// octet for IPv4 (keeping a /24), or everything past the first 48 bits for
/// IPv6 (keeping a /48, the usual site-allocation boundary) — identical to
/// the C reference's behaviour.
pub fn anonymise_addr(addr: &SocketAddr) -> String {
    match addr.ip() {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.*", o[0], o[1], o[2])
        }
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:*", s[0], s[1], s[2])
        }
    }
}
