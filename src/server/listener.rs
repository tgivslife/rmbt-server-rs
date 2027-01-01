// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

//! The addresses the server listens on, and the loop that accepts the connections.

use anyhow::Context;
use log::{debug, error, info, warn};
use mio::net::TcpListener as MioListener;
use mio::{Events, Interest, Poll, Token};
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::mem;
use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::Shared;
use super::connection::client_name;
use super::workers::Workers;
use crate::events::ConnInfo;
use crate::stream::canonical;

/// How often the shutdown signal and the time limits are checked.
const CHECK_INTERVAL: Duration = Duration::from_millis(100);

/// The open ports, before connections are accepted.
pub struct Listeners {
    pub tcp: Vec<TcpListener>,
    pub tls: Vec<TcpListener>,
}

/// One of them in the accept loop.
struct Port {
    listener: MioListener,
    tls: bool,
    /// The last accept failed. It is tried again without an event: there is only one for new
    /// connections, not for those that are waiting already.
    failed: bool,
}

impl Listeners {
    pub(super) fn bind(tcp_addrs: &[SocketAddr], tls_addrs: &[SocketAddr]) -> anyhow::Result<Self> {
        // `[::]` takes IPv4 clients too. It has to leave them to the IPv4 addresses that are given
        // for the same port, or the port is taken for the second of the two.
        let has_ipv4 = |port| {
            let mut all = tcp_addrs.iter().chain(tls_addrs);
            all.any(|addr| addr.is_ipv4() && addr.port() == port)
        };
        let bind_all = |kind, addrs: &[SocketAddr]| {
            let mut listeners = Vec::new();
            for addr in addrs {
                let all_ipv6 = addr.ip() == Ipv6Addr::UNSPECIFIED;
                let ipv6_only = all_ipv6 && has_ipv4(addr.port());
                if all_ipv6 && !has_ipv6() {
                    // As in the defaults: it is only for IPv6 clients, and there are none.
                    if ipv6_only {
                        warn!("{kind} not listening on {addr}: this machine has no IPv6");
                        continue;
                    }
                    let port = addr.port();
                    anyhow::bail!(
                        "{kind} bind on {addr} failed: this machine has no IPv6, use 0.0.0.0:{port}"
                    );
                }
                let listener = bind_listener(*addr, ipv6_only)
                    .with_context(|| format!("{kind} bind on {addr} failed"))?;
                info!("{kind} listening on {addr}");
                listeners.push(listener);
            }
            anyhow::Ok(listeners)
        };
        let tcp = bind_all("TCP", tcp_addrs)?;
        let tls = bind_all("TLS", tls_addrs)?;
        if tcp.is_empty() && tls.is_empty() {
            anyhow::bail!("nothing to listen on: TCP needs -l, TLS needs -c and -k");
        }
        Ok(Self { tcp, tls })
    }

    /// Give new connections to the workers, until `shutdown` is set. In between, end those that
    /// have exceeded their time limit.
    pub(super) fn accept(
        self,
        shutdown: &AtomicBool,
        workers: &mut Workers,
        shared: &Shared,
    ) -> io::Result<()> {
        let mut poll = Poll::new()?;
        let mut ports = Vec::new();
        for (listeners, tls) in [(self.tcp, false), (self.tls, true)] {
            for listener in listeners {
                // mio requires non-blocking mode.
                listener.set_nonblocking(true)?;
                let mut listener = MioListener::from_std(listener);
                poll.registry()
                    .register(&mut listener, Token(ports.len()), Interest::READABLE)?;
                ports.push(Port {
                    listener,
                    tls,
                    failed: false,
                });
            }
        }
        info!("ready for connections ({} listener(s))", ports.len());

        let mut events = Events::with_capacity(16);
        let mut last_id = 0;
        let mut last_check = Instant::now();
        loop {
            // Block until a connection arrives or it is time for the checks.
            // A delivered signal (SIGINT/SIGTERM for shutdown) interrupts the
            // blocking poll() syscall with EINTR — that is not a failure: go on
            // to the shutdown-flag check below, which reacts to it.
            if let Err(e) = poll.poll(&mut events, Some(CHECK_INTERVAL))
                && e.kind() != io::ErrorKind::Interrupted
            {
                return Err(e);
            }

            if shutdown.load(Ordering::Relaxed) {
                break;
            }

            // Not more often than that, however many connections arrive.
            if last_check.elapsed() >= CHECK_INTERVAL {
                last_check = Instant::now();
                workers.end_overdue();
                workers.log_dropped();
            }

            for (i, port) in ports.iter_mut().enumerate() {
                if port.failed || events.iter().any(|event| event.token().0 == i) {
                    port.accept_waiting(&mut last_id, workers, shared);
                }
            }
        }
        info!("shutdown signal received");
        // The ports are closed now: new clients are refused, instead of waiting for an answer.
        Ok(())
    }
}

impl Port {
    /// Accept all connections that are waiting. `last_id` is the number of the last one, on
    /// whatever port.
    fn accept_waiting(&mut self, last_id: &mut usize, workers: &mut Workers, shared: &Shared) {
        let failed_before = mem::take(&mut self.failed);
        loop {
            match self.listener.accept() {
                Ok((stream, addr)) => {
                    let addr = canonical(addr);
                    let client = client_name(&addr, shared.config.log_full_ip);
                    let stream = TcpStream::from(stream);
                    let _ = stream.set_nodelay(true);
                    // Accepted sockets are non-blocking (inherited from mio);
                    // worker threads use blocking I/O so we must reset it here.
                    if let Err(e) = stream.set_nonblocking(false) {
                        error!("set_nonblocking(false) failed for {client}: {e}");
                        continue;
                    }
                    *last_id += 1;
                    debug!(
                        "[conn {last_id}] accepted {} connection from {client}, port {}",
                        if self.tls { "TLS" } else { "TCP" },
                        addr.port()
                    );
                    let conn = ConnInfo {
                        id: *last_id,
                        ip: addr.ip(),
                        client,
                        tls: self.tls,
                        sink: shared.sink.clone(),
                    };
                    workers.serve(conn, stream);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                // Such as too many open files. Until enough are closed it fails again
                // and again, but is only logged once.
                Err(e) => {
                    if !failed_before {
                        error!("accept error: {e}");
                    }
                    self.failed = true;
                    break;
                }
            }
        }
    }
}

/// Whether this machine has IPv6 at all. Linux has none if it was started with `ipv6.disable=1`.
/// If IPv4 does not work either, something else is wrong, such as too many open files.
fn has_ipv6() -> bool {
    let works = |domain| Socket::new(domain, Type::STREAM, None).is_ok();
    works(Domain::IPV6) || !works(Domain::IPV4)
}

/// Bind a TCP listener on the given address, like `TcpListener::bind`. `[::]` also takes IPv4
/// clients, except with `ipv6_only`.
fn bind_listener(addr: SocketAddr, ipv6_only: bool) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if cfg!(unix) {
        // A restarted server gets its port back at once. On Windows it does so anyway, and
        // the option would let another program take the port as well.
        socket.set_reuse_address(true)?;
    }
    if addr.is_ipv6() {
        // The default differs between systems.
        socket.set_only_v6(ipv6_only)?;
    }
    socket.bind(&addr.into())?;
    // With too few places, Linux falls back to SYN cookies when many clients connect at once. The
    // connections of Windows clients are then too slow for a measurement.
    socket.listen(1024)?;
    Ok(socket.into())
}
