//! A TCP connection that another thread can end.

use socket2::SockRef;
use std::io::{self, ErrorKind, IoSlice, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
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
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// When the time is up, see [`Tcp::set_time_limit`].
    deadline: Option<Instant>,
    /// See [`Tcp::end_reason`].
    end_reason: Option<&'static str>,
}

impl Inner {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The first `reason` counts.
    fn end(&self, reason: &'static str) {
        self.state().end_reason.get_or_insert(reason);
        let _ = self.socket.shutdown(Shutdown::Both);
        #[cfg(windows)]
        cancel_waiting(&self.socket);
    }
}

impl From<TcpStream> for Tcp {
    fn from(socket: TcpStream) -> Self {
        Self(Arc::new(Inner {
            socket,
            state: Mutex::default(),
        }))
    }
}

impl Tcp {
    pub fn socket(&self) -> &TcpStream {
        &self.0.socket
    }

    /// When the connection closes, drop what the client has not received, with a reset. Windows
    /// ignores this if the connection was ended before.
    pub fn drop_unsent(&self) {
        let _ = SockRef::from(self.socket()).set_linger(Some(Duration::ZERO));
    }

    pub fn handle(&self) -> TcpHandle {
        TcpHandle(Arc::downgrade(&self.0))
    }

    /// How long the connection may take from now on, for whatever it does. Nothing happens
    /// here when the time is up: that is left to [`TcpHandle::end_if_overdue`].
    pub fn set_time_limit(&self, limit: Option<Duration>) {
        self.0.state().deadline = limit.map(|time| Instant::now() + time);
    }

    /// Why the server ended it: the reason given to [`TcpHandle::end`], or `timeout` if nothing
    /// came or could be sent for too long.
    pub fn end_reason(&self) -> Option<&'static str> {
        self.0.state().end_reason
    }

    /// How many of the bytes sent the client has not confirmed yet. Only Linux says so, elsewhere it
    /// is always 0.
    pub fn unconfirmed(&self) -> u64 {
        #[cfg(target_os = "linux")]
        return unconfirmed(self.socket());
        #[cfg(not(target_os = "linux"))]
        0
    }

    /// If the server ended the connection, say so instead of `result`.
    fn explain(&self, result: io::Result<usize>) -> io::Result<usize> {
        // Which kind the socket's own timeout has depends on the system.
        if let Err(e) = &result
            && matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
        {
            // Really end it: TLS does not pass on the error of a write, and would go on.
            self.0.end("timeout");
        }
        self.fail_if_ended()?;
        result
    }

    fn fail_if_ended(&self) -> io::Result<()> {
        match self.end_reason() {
            Some(reason) => Err(io::Error::other(format!("ended by the server: {reason}"))),
            None => Ok(()),
        }
    }

    /// Sleep for `time`. Fails as soon as the connection is ended.
    pub fn wait(&self, time: Duration) -> io::Result<()> {
        let until = Instant::now() + time;
        loop {
            self.fail_if_ended()?;
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            thread::sleep(left.min(Duration::from_millis(100)));
        }
    }
}

impl TcpHandle {
    pub fn is_open(&self) -> bool {
        self.0.strong_count() > 0
    }

    /// End the connection: the thread that uses it gets an error, also if it is waiting at the
    /// moment. The first `reason` counts. Returns false if the connection was closed already.
    pub fn end(&self, reason: &'static str) -> bool {
        let Some(tcp) = self.0.upgrade() else {
            return false;
        };
        tcp.end(reason);
        true
    }

    /// End the connection if it has exceeded its time limit.
    pub fn end_if_overdue(&self) {
        let overdue = self.0.upgrade().is_some_and(|tcp| {
            let state = tcp.state();
            state.end_reason.is_none() && state.deadline.is_some_and(|at| Instant::now() >= at)
        });
        if overdue {
            self.end("timeout");
        }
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

/// Also after the client has left.
#[cfg(target_os = "linux")]
fn unconfirmed(socket: &TcpStream) -> u64 {
    use std::os::fd::AsRawFd;

    let mut bytes: libc::c_int = 0;
    // SAFETY: the function only writes to `bytes`, which is valid for the whole time.
    let done = unsafe { libc::ioctl(socket.as_raw_fd(), libc::TIOCOUTQ, &raw mut bytes) } == 0;
    if done {
        bytes.try_into().unwrap_or(0)
    } else {
        0
    }
}

impl Read for Tcp {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.socket().read(buf) {
            Ok(n) if n > 0 => Ok(n),
            // The end of the data is also what a read gets when the server ended the connection.
            other => self.explain(other),
        }
    }
}

impl Write for Tcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket().write(buf).or_else(|e| self.explain(Err(e)))
    }

    // TLS sends its records this way.
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let result = self.socket().write_vectored(bufs);
        result.or_else(|e| self.explain(Err(e)))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket().flush()
    }
}
