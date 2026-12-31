//! The limit for open files. On Linux, each connection counts as one.

use log::warn;
use std::io;

use crate::config::Config;

/// Files besides the connections: the listeners, the log and the like.
const OTHERS: usize = 20;

/// Raise the limit as far as the system allows. It often starts at 1024, for old programs that
/// cannot deal with more, and others are expected to raise it. The server can also do without, so
/// problems only end up in the log.
pub fn raise_limit(config: &Config) {
    let connections = config.num_workers.saturating_add(config.queue_length());
    let needed = connections.saturating_add(OTHERS) as u64;
    match raise() {
        Ok(allowed) if allowed < needed => warn!(
            "only {allowed} open files are allowed, but up to {needed} are needed: \
             raise the hard limit (ulimit -Hn), or use fewer workers (-t)"
        ),
        Ok(_) => {}
        Err(e) => {
            warn!("cannot raise the limit for open files, up to {needed} are needed: {e}");
        }
    }
}

/// Returns how many are allowed now.
fn raise() -> io::Result<u64> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: both functions only use `limit`, which is valid for the whole time.
    let done = unsafe {
        libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) == 0 && {
            limit.rlim_cur = limit.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) == 0
        }
    };
    if done {
        Ok(limit.rlim_cur)
    } else {
        Err(io::Error::last_os_error())
    }
}
