//! A TCP connection that another thread can end.

use std::io::{self, IoSlice, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::thread;
use std::time::{Duration, Instant};

/// A TCP connection, which closes when its last clone is dropped.
#[derive(Clone)]
pub struct Tcp(Arc<Inner>);

/// Refers to a connection without keeping it open.
#[derive(Default)]
pub struct TcpHandle(Weak<Inner>);

struct Inner {
    socket: TcpStream,
    /// Set when it was ended with [`TcpHandle::end`].
    ended: AtomicBool,
}

impl From<TcpStream> for Tcp {
    fn from(socket: TcpStream) -> Self {
        Self(Arc::new(Inner {
            socket,
            ended: AtomicBool::new(false),
        }))
    }
}

impl Tcp {
    pub fn socket(&self) -> &TcpStream {
        &self.0.socket
    }

    pub fn handle(&self) -> TcpHandle {
        TcpHandle(Arc::downgrade(&self.0))
    }

    /// True once it was ended with [`TcpHandle::end`].
    pub fn was_ended(&self) -> bool {
        self.0.ended.load(Ordering::Relaxed)
    }

    /// Sleep for `time`. Fails as soon as the connection is ended.
    pub fn wait(&self, time: Duration) -> io::Result<()> {
        let until = Instant::now() + time;
        while !self.was_ended() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            thread::sleep(left.min(Duration::from_millis(100)));
        }
        Err(io::ErrorKind::ConnectionAborted.into())
    }
}

impl TcpHandle {
    pub fn is_open(&self) -> bool {
        self.0.strong_count() > 0
    }

    /// End the connection: the thread that uses it gets an error or the end of the data, also
    /// if it is waiting at the moment. Returns false if the connection was closed already.
    pub fn end(&self) -> bool {
        let Some(tcp) = self.0.upgrade() else {
            return false;
        };
        tcp.ended.store(true, Ordering::Relaxed);
        let _ = tcp.socket.shutdown(Shutdown::Both);
        #[cfg(windows)]
        cancel_waiting(&tcp.socket);
        true
    }
}

/// On Windows, a shutdown only affects later calls, not the one that is waiting.
#[cfg(windows)]
fn cancel_waiting(socket: &TcpStream) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::{Foundation::HANDLE, System::IO::CancelIoEx};

    // SAFETY: the handle is valid, as `socket` is still open. Without the second argument the
    // function needs no memory from us; it stands for all operations on the handle.
    unsafe {
        CancelIoEx(socket.as_raw_socket() as HANDLE, std::ptr::null());
    }
}

impl Read for Tcp {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket().read(buf)
    }
}

impl Write for Tcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket().write(buf)
    }

    // TLS sends its records this way.
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.socket().write_vectored(bufs)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket().flush()
    }
}
