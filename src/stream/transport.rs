// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use rustls::ServerConnection;
use std::io::{self, IoSlice, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;

use crate::config::constants::{MAX_HEAD_SIZE, MAX_WRITE_SIZE};
use crate::stream::Tcp;

/// Unified transport layer: either a plain TCP socket or a TLS-wrapped socket.
///
/// Both variants implement `Read + Write` so that `tungstenite::WebSocket<Transport>`
/// works for WebSocket-over-TCP and WebSocket-over-TLS with no extra boxing.
pub enum Transport {
    Plain(Tcp),
    // Boxed: a `ServerConnection` holds sizeable TLS state, so keeping it inline
    // would bloat every `Transport` (and every `Stream`) to the TLS size even for
    // plain connections. The box keeps the enum small.
    Tls(Box<rustls::StreamOwned<ServerConnection, Tcp>>),
}

impl Transport {
    /// Wrap a plain TCP stream.
    pub fn plain(tcp: impl Into<Tcp>) -> Self {
        Transport::Plain(tcp.into())
    }

    /// Perform a TLS server handshake and return a TLS transport.
    pub fn tls(tcp: impl Into<Tcp>, tls_cfg: Arc<rustls::ServerConfig>) -> io::Result<Self> {
        let mut tcp = tcp.into();
        let mut conn = ServerConnection::new(tls_cfg).map_err(io::Error::other)?;
        // By default it is 64 KiB. Then a chunk of that size would not go out at once over
        // WebSocket: the last few bytes would need a write of their own.
        conn.set_buffer_limit(Some(MAX_WRITE_SIZE + MAX_HEAD_SIZE));
        conn.complete_io(&mut tcp)?;
        Ok(Transport::Tls(Box::new(rustls::StreamOwned::new(
            conn, tcp,
        ))))
    }

    /// The connection underneath.
    pub fn tcp(&self) -> &Tcp {
        match self {
            Transport::Plain(s) => s,
            Transport::Tls(s) => s.get_ref(),
        }
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.tcp().socket().peer_addr().ok().map(canonical)
    }

    /// Send a TLS `close_notify` (no-op for plain TCP) after a plain HTTP
    /// response, so the client sees a clean end of stream.
    pub fn close(&mut self) {
        if let Transport::Tls(s) = self {
            s.conn.send_close_notify();
            let _ = s.flush();
        }
    }
}

/// The usual form of a client's address: an IPv4 client of a listener on `[::]` comes as
/// `::ffff:a.b.c.d`, which becomes `a.b.c.d` again.
pub fn canonical(mut addr: SocketAddr) -> SocketAddr {
    addr.set_ip(addr.ip().to_canonical());
    addr
}

impl Read for Transport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Transport::Plain(s) => s.read(buf),
            Transport::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Transport::Plain(s) => s.write(buf),
            Transport::Tls(s) => s.write(buf),
        }
    }
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        match self {
            Transport::Plain(s) => s.write_vectored(bufs),
            // `StreamOwned` would write only the first part, the borrowed `Stream` writes them all.
            Transport::Tls(s) => rustls::Stream::new(&mut s.conn, &mut s.sock).write_vectored(bufs),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Transport::Plain(s) => s.flush(),
            Transport::Tls(s) => s.flush(),
        }
    }
}
