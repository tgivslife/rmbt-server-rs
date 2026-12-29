//! Keeps one address from holding all workers with connections that never log in, and from filling
//! the queue in front of them.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use log::warn;

use crate::config::Config;
use crate::config::constants::{MIN_PER_ADDRESS, QUEUE_PER_OTHERS, WORKERS_PER_LOGIN};

/// Counts connections for each address, up to a limit.
pub struct AddressLimit {
    /// The most that one address may have.
    limit: usize,
    /// What the log says about them.
    what: &'static str,
    /// Only addresses that have one.
    open: Mutex<HashMap<IpAddr, Open>>,
}

#[derive(Default)]
struct Open {
    count: usize,
    /// It had too many already, and the log says so.
    refused: bool,
}

/// A connection that counts until this is dropped.
pub struct Counted {
    by: Arc<AddressLimit>,
    address: IpAddr,
}

impl AddressLimit {
    /// For connections that a worker serves and that have not logged in yet.
    pub fn logins(config: &Config) -> Arc<Self> {
        let default = (config.num_workers / WORKERS_PER_LOGIN).max(MIN_PER_ADDRESS);
        let limit = config.logins_per_address.unwrap_or(default);
        Self::new(config, limit, "have not logged in yet")
    }

    /// For connections that wait for a worker, in a queue with this many `places`. These cannot
    /// log in yet, so there may be more of them.
    pub fn waiting(config: &Config, places: usize) -> Arc<Self> {
        let limit = (places - places / QUEUE_PER_OTHERS).max(MIN_PER_ADDRESS);
        Self::new(config, limit, "are waiting for a worker")
    }

    fn new(config: &Config, limit: usize, what: &'static str) -> Arc<Self> {
        let off = config.logins_per_address == Some(0);
        Arc::new(Self {
            limit: if off { usize::MAX } else { limit },
            what,
            open: Mutex::default(),
        })
    }

    /// Count a connection from `ip`, which the log calls `client`. `None` if there are too many
    /// already.
    pub fn count(self: &Arc<Self>, ip: IpAddr, client: &str) -> Option<Counted> {
        let address = counted_as(ip);
        let mut all = self.lock();
        let open = all.entry(address).or_default();
        if open.count >= self.limit {
            // Once is enough: whoever floods the server must not flood the log as well.
            if !open.refused {
                open.refused = true;
                let (count, what) = (open.count, self.what);
                warn!("refusing connections from {client}: {count} {what}");
            }
            return None;
        }
        open.count += 1;
        Some(Counted {
            by: self.clone(),
            address,
        })
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<IpAddr, Open>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        let mut all = self.by.lock();
        if let Some(open) = all.get_mut(&self.address) {
            open.count -= 1;
            if open.count == 0 {
                all.remove(&self.address);
            }
        }
    }
}

/// With IPv6, a single customer has a whole block of addresses, often a /56. Phones have a /64
/// each, so up to 256 of them share a limit, as many clients behind one IPv4 address do.
fn counted_as(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & (!0 << (128 - 56))).into(),
    }
}
