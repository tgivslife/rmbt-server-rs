// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

/// Transport-level I/O: plain TCP or TLS-wrapped TCP.
///
/// Both variants implement `Read + Write` so they can be passed directly to
/// `tungstenite::WebSocket` for WebSocket framing, or used as-is for raw RMBT.
mod tcp;
mod transport;

pub use tcp::{Tcp, TcpHandle};
pub use transport::{Transport, canonical};

use std::io::{self, BufRead, BufReader, IoSlice, Read, Write};
use std::time::Duration;
use tungstenite::protocol::CloseFrame;
use tungstenite::protocol::frame::FrameHeader;
use tungstenite::protocol::frame::coding::{CloseCode, Data, OpCode};
use tungstenite::{Bytes, Error, Message, Utf8Bytes, WebSocket, error::ProtocolError};

use crate::config::constants::{GOODBYE_LIMIT_SECS, MAX_CHUNK_SIZE, MAX_LINE_LENGTH};

// ─── Stream ──────────────────────────────────────────────────────────────────

/// A connection as seen by protocol handlers.
///
/// After the HTTP-upgrade phase the raw TCP/TLS transport is optionally
/// promoted to a WebSocket.  Protocol logic only calls the methods below and
/// never touches the transport directly.
pub enum Stream {
    /// Plain TCP or TLS — RMBT lines sent as raw bytes.
    Raw(BufReader<Transport>),
    /// WebSocket over TCP or TLS — RMBT lines sent as text/binary frames.
    WebSocket {
        /// Boxed: `tungstenite::WebSocket` is far larger than `BufReader`, so keeping
        /// it inline would size every `Stream` (including raw ones) to the WS variant.
        socket: Box<WebSocket<Transport>>,
        /// What the last message has beyond the chunk it was read for.
        rest: Bytes,
    },
}

impl Stream {
    pub fn raw(transport: Transport) -> Self {
        Stream::Raw(BufReader::new(transport))
    }

    pub fn websocket(socket: WebSocket<Transport>) -> Self {
        Stream::WebSocket {
            socket: Box::new(socket),
            rest: Bytes::new(),
        }
    }

    /// Read one newline-terminated protocol line (newline is stripped).
    /// Returns an error on EOF or if the line exceeds `MAX_LINE_LENGTH`.
    pub fn read_line(&mut self) -> io::Result<String> {
        match self {
            Stream::Raw(br) => {
                // Bound the read to MAX_LINE_LENGTH+1 bytes so a client cannot
                // exhaust memory by sending a "line" that never contains a
                // newline: `read_until` would otherwise buffer without limit.
                let mut buf = Vec::new();
                let n = br
                    .by_ref()
                    .take(MAX_LINE_LENGTH as u64 + 1)
                    .read_until(b'\n', &mut buf)?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed",
                    ));
                }
                // Over the cap (with or without a terminating newline) → refuse.
                if buf.len() > MAX_LINE_LENGTH {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
                }
                // strip trailing \n and \r\n
                if buf.last() == Some(&b'\n') {
                    buf.pop();
                }
                if buf.last() == Some(&b'\r') {
                    buf.pop();
                }
                String::from_utf8(buf).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in line")
                })
            }
            Stream::WebSocket { socket: ws, rest } => {
                // A line is a message of its own, so this came after the last chunk of an upload.
                rest.clear();
                // WebSocket frames arrive complete; keep reading until we get a
                // text or binary frame (skip control frames like Ping/Pong).
                loop {
                    match ws.read() {
                        // As on a raw connection. After the login a message may be larger.
                        Ok(message) if message.len() > MAX_LINE_LENGTH => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "line too long",
                            ));
                        }
                        Ok(Message::Text(t)) => {
                            return Ok(t.trim_end_matches('\n').trim_end_matches('\r').to_string());
                        }
                        Ok(Message::Binary(b)) => {
                            let mut s = String::from_utf8_lossy(&b).into_owned();
                            if s.ends_with('\n') {
                                s.pop();
                            }
                            if s.ends_with('\r') {
                                s.pop();
                            }
                            return Ok(s);
                        }
                        Ok(Message::Close(_)) => {
                            return Err(io::Error::new(io::ErrorKind::ConnectionReset, "ws close"));
                        }
                        Ok(_) => {} // ping/pong/continuation
                        Err(e) => return Err(websocket_error(e)),
                    }
                }
            }
        }
    }

    /// Write a protocol line, over WebSocket as a text message.
    pub fn write_line(&mut self, line: &str) -> io::Result<()> {
        match self {
            Stream::Raw(br) => br.get_mut().write_all(line.as_bytes()),
            Stream::WebSocket { socket, .. } => {
                socket.send(Message::text(line)).map_err(websocket_error)
            }
        }
    }

    /// Get ready for `write_chunks`. Returns what has to come before each chunk of `size` bytes:
    /// the head of a binary message over WebSocket, otherwise nothing.
    pub fn start_chunks(&mut self, size: usize) -> io::Result<Vec<u8>> {
        let mut head = Vec::new();
        if let Stream::WebSocket { socket, .. } = self {
            // The chunks go past the WebSocket's own buffer.
            socket.flush().map_err(websocket_error)?;
            let binary = FrameHeader {
                opcode: OpCode::Data(Data::Binary),
                ..FrameHeader::default()
            };
            binary
                .format(size as u64, &mut head)
                .map_err(websocket_error)?;
        }
        Ok(head)
    }

    /// Write `parts`, which together are whole chunks with their heads, as one piece.
    pub fn write_chunks(&mut self, mut parts: &mut [IoSlice<'_>]) -> io::Result<()> {
        let transport = self.transport_mut();
        // Leaves out empty parts.
        IoSlice::advance_slices(&mut parts, 0);
        while !parts.is_empty() {
            match transport.write_vectored(parts) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(written) => IoSlice::advance_slices(&mut parts, written),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Read exactly `buf.len()` bytes, whatever the WebSocket messages they come in. What the
    /// last one has beyond that is kept for the next call.
    pub fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        match self {
            Stream::Raw(br) => br.read_exact(buf),
            Stream::WebSocket { socket, rest } => {
                let mut filled = 0;
                while filled < buf.len() {
                    if rest.is_empty() {
                        match socket.read() {
                            Ok(data @ (Message::Binary(_) | Message::Text(_))) => {
                                *rest = data.into_data();
                            }
                            Ok(Message::Close(_)) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::ConnectionReset,
                                    "ws close",
                                ));
                            }
                            Ok(_) => {} // ping/pong/continuation
                            Err(e) => return Err(websocket_error(e)),
                        }
                    }
                    let n = rest.len().min(buf.len() - filled);
                    buf[filled..filled + n].copy_from_slice(&rest.split_to(n));
                    filled += n;
                }
                Ok(())
            }
        }
    }

    /// Accept WebSocket messages with a whole chunk from now on, not only lines.
    pub fn allow_chunks(&mut self) {
        if let Stream::WebSocket { socket, .. } = self {
            socket.set_config(|config| {
                config.max_message_size = Some(MAX_CHUNK_SIZE as usize);
                config.max_frame_size = Some(MAX_CHUNK_SIZE as usize);
            });
        }
    }

    /// Say goodbye, so that the client can tell the end from a broken connection: with the closing
    /// message of the WebSocket, then with that of TLS. Errors do not matter, as the client may be
    /// gone already.
    ///
    /// A WebSocket client answers. With `wait` the connection stays open until then, but not for
    /// longer than `GOODBYE_LIMIT_SECS`. Otherwise the answer finds a closed connection, and Chrome
    /// sometimes takes that for an error after all. The message of TLS has to come after the answer:
    /// Firefox takes it for an error before. So a client that does not answer in time goes without.
    pub fn close(&mut self, wait: bool) {
        let limit = Duration::from_secs(GOODBYE_LIMIT_SECS);
        self.tcp().set_time_limit(Some(limit));
        if let Stream::WebSocket { socket, .. } = self {
            // If the client was first, this sends the answer to its message instead.
            let _ = socket.close(Some(CloseFrame {
                code: CloseCode::Normal,
                reason: Utf8Bytes::default(),
            }));
            while wait && socket.read().is_ok() {}
        }
        self.transport_mut().close();
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Stream::Raw(_) => "raw",
            Stream::WebSocket { .. } => "websocket",
        }
    }

    /// Peer address, if available.
    pub fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.transport().peer_addr()
    }

    /// The connection underneath.
    pub fn tcp(&self) -> &Tcp {
        self.transport().tcp()
    }

    fn transport(&self) -> &Transport {
        match self {
            Stream::Raw(br) => br.get_ref(),
            Stream::WebSocket { socket, .. } => socket.get_ref(),
        }
    }

    fn transport_mut(&mut self) -> &mut Transport {
        match self {
            Stream::Raw(br) => br.get_mut(),
            Stream::WebSocket { socket, .. } => socket.get_mut(),
        }
    }
}

/// As an I/O error. When the client is gone, it has the same kind as on a raw connection.
fn websocket_error(e: Error) -> io::Error {
    match e {
        Error::Io(e) => e,
        Error::ConnectionClosed | Error::Protocol(ProtocolError::ResetWithoutClosingHandshake) => {
            io::Error::new(io::ErrorKind::ConnectionReset, e.to_string())
        }
        e => io::Error::other(e.to_string()),
    }
}
