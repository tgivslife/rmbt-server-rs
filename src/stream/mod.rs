// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

//! Transport-level I/O: plain TCP or TLS-wrapped TCP.
//!
//! Both variants implement `Read + Write`, so that they can be used as they are for raw RMBT, or
//! with `Frames` and `tungstenite::WebSocket` on top for WebSocket framing.

mod frames;
mod tcp;
mod transport;

pub use tcp::{Tcp, TcpHandle};
pub use transport::{Transport, canonical};

use frames::Frames;

use std::io::{self, BufRead, BufReader, IoSlice, Read, Write};
use std::time::Duration;
use tungstenite::protocol::frame::FrameHeader;
use tungstenite::protocol::frame::coding::{CloseCode, Data, OpCode};
use tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tungstenite::{Error, Message, Utf8Bytes, WebSocket, error::ProtocolError};

use crate::config::constants::{GOODBYE_LIMIT_SECS, MAX_LINE_LENGTH, READ_BUFFER_SIZE};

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
    ///
    /// Boxed: `tungstenite::WebSocket` is far larger than `BufReader`, so keeping
    /// it inline would size every `Stream` (including raw ones) to the WS variant.
    WebSocket(Box<WebSocket<Frames>>),
}

impl Stream {
    pub fn raw(transport: Transport) -> Self {
        Stream::Raw(BufReader::with_capacity(READ_BUFFER_SIZE, transport))
    }

    /// The server's side of a WebSocket, after the handshake.
    pub fn websocket(transport: Transport) -> Self {
        // The library only gets lines to read, see `Frames`.
        let config = WebSocketConfig::default()
            .read_buffer_size(MAX_LINE_LENGTH)
            .max_message_size(Some(MAX_LINE_LENGTH));
        let frames = Frames::new(transport);
        // Role::Server: it expects masked frames from clients and sends unmasked ones
        // (RFC 6455 §5.1).
        let socket = WebSocket::from_raw_socket(frames, Role::Server, Some(config));
        Stream::WebSocket(Box::new(socket))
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
            Stream::WebSocket(ws) => {
                // WebSocket frames arrive complete; keep reading until we get a
                // text or binary frame (skip control frames like Ping/Pong).
                loop {
                    match ws.read() {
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
            Stream::WebSocket(ws) => ws.send(Message::text(line)).map_err(websocket_error),
        }
    }

    /// Get ready for `write_chunks`. Returns what has to come before each chunk of `size` bytes:
    /// the head of a binary message over WebSocket, otherwise nothing.
    pub fn start_chunks(&mut self, size: usize) -> io::Result<Vec<u8>> {
        let mut head = Vec::new();
        if let Stream::WebSocket(ws) = self {
            // The chunks go past the WebSocket's own buffer.
            ws.flush().map_err(websocket_error)?;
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

    /// Read a chunk of `size` bytes, whatever the WebSocket messages they come in. Returns its last
    /// byte, the only one that matters. So the others are not kept: a chunk may have 4 MiB.
    pub fn read_chunk(&mut self, size: usize) -> io::Result<u8> {
        let mut left = size;
        let mut last_byte = 0;
        while left > 0 {
            let taken = match self {
                Stream::Raw(br) => match frames::take(br, left)? {
                    (0, _) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    taken => taken,
                },
                Stream::WebSocket(ws) => take_data(ws, left)?,
            };
            left -= taken.0;
            last_byte = taken.1;
        }
        Ok(last_byte)
    }

    /// Wait for the end of the WebSocket message with the last chunk. What it has after the chunk is
    /// ignored, as in the original.
    pub fn end_upload(&mut self) -> io::Result<()> {
        if let Stream::WebSocket(ws) = self {
            while ws.get_ref().unfinished {
                take_data(ws, usize::MAX)?;
            }
        }
        Ok(())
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
        if let Stream::WebSocket(ws) = self {
            // If the client was first, this sends the answer to its message instead.
            let _ = ws.close(Some(CloseFrame {
                code: CloseCode::Normal,
                reason: Utf8Bytes::default(),
            }));
            ws.get_mut().closing = true;
            // Not if the client was first.
            while wait && ws.can_read() && take_data(ws, usize::MAX).is_ok() {}
        }
        self.transport_mut().close();
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Stream::Raw(_) => "raw",
            Stream::WebSocket(_) => "websocket",
        }
    }

    /// The connection underneath.
    pub fn tcp(&self) -> &Tcp {
        self.transport().tcp()
    }

    fn transport(&self) -> &Transport {
        match self {
            Stream::Raw(br) => br.get_ref(),
            Stream::WebSocket(ws) => ws.get_ref().transport(),
        }
    }

    fn transport_mut(&mut self) -> &mut Transport {
        match self {
            Stream::Raw(br) => br.get_mut(),
            Stream::WebSocket(ws) => ws.get_mut().transport_mut(),
        }
    }
}

/// Take data of an upload, see `Frames::take_data`. The library reads what comes in between.
fn take_data(ws: &mut WebSocket<Frames>, most: usize) -> io::Result<(usize, u8)> {
    loop {
        if let Some(taken) = ws.get_mut().take_data(most)? {
            return Ok(taken);
        }
        match ws.read() {
            Ok(Message::Close(_)) => {
                return Err(io::Error::new(io::ErrorKind::ConnectionReset, "ws close"));
            }
            // Send the answer to a ping.
            Ok(_) => ws.flush().map_err(websocket_error)?,
            Err(e) => return Err(websocket_error(e)),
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
