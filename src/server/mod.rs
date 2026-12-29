// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

//! Starting and stopping the server. One thread accepts the connections (`listener`), a fixed
//! number of others serve them (`workers`), each one connection at a time (`connection`).

use log::{info, warn};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, atomic::AtomicBool};

use crate::config::parser::read_secret_keys;
use crate::config::{Config, SecretKey};
use crate::events::EventSink;
use crate::protocol::chunks;
use crate::tls::build_tls_config;
use address_limit::AddressLimit;
use listener::Listeners;
use workers::Workers;

pub mod address_limit;
pub mod connection;
pub mod listener;
mod workers;

/// What all connections have in common.
struct Shared {
    config: Config,
    keys: Vec<SecretKey>,
    logins: Arc<AddressLimit>,
    /// `None` without a certificate.
    tls: Option<Arc<rustls::ServerConfig>>,
    /// `None` without a collector for the events.
    sink: Option<Arc<EventSink>>,
}

/// The top-level server object.
pub struct Server {
    pub listeners: Listeners,
    workers: Workers,
    shared: Arc<Shared>,
    shutdown: Arc<AtomicBool>,
}

impl Server {
    /// Load secret keys and certificate, bind listeners, and start worker threads.
    /// Fails if any of it is not possible; nothing is reported here.
    pub fn new(
        config: Config,
        tcp_addrs: &[SocketAddr],
        tls_addrs: &[SocketAddr],
        sink: Option<Arc<EventSink>>,
    ) -> anyhow::Result<Self> {
        let keys = load_keys(&config)?;
        let tls = load_certificate(&config)?;
        let tls_addrs = if tls.is_some() { tls_addrs } else { &[] };
        let listeners = Listeners::bind(tcp_addrs, tls_addrs)?;

        chunks::prepare();
        let shared = Arc::new(Shared {
            logins: AddressLimit::logins(&config),
            config,
            keys,
            tls,
            sink,
        });
        Ok(Self {
            listeners,
            workers: Workers::start(&shared)?,
            shared,
            shutdown: Arc::default(),
        })
    }

    /// Serve clients (blocking). Once the shutdown signal is set, it takes no new connections,
    /// lets the workers finish and returns.
    pub fn run(mut self) -> io::Result<()> {
        self.listeners
            .accept(&self.shutdown, &mut self.workers, &self.shared)?;
        self.workers.stop();
        Ok(())
    }

    pub fn shutdown_signal(&self) -> Arc<AtomicBool> {
        self.shutdown.clone()
    }
}

/// Keys are loaded even with `--no-token-check`: that flag only affects the measurement, while
/// `/ip` always verifies tokens and signs with them.
fn load_keys(config: &Config) -> anyhow::Result<Vec<SecretKey>> {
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
    Ok(keys)
}

/// `None` if no certificate is given: then there is no TLS.
fn load_certificate(config: &Config) -> anyhow::Result<Option<Arc<rustls::ServerConfig>>> {
    let (Some(cert), Some(key)) = (&config.cert_path, &config.key_path) else {
        info!("no cert/key configured — TLS disabled");
        return Ok(None);
    };
    let tls = build_tls_config(cert, key, config.tls13_only)?;
    let versions = if config.tls13_only {
        "TLS1.3 only"
    } else {
        "TLS1.2+1.3"
    };
    info!("TLS configured (cert={cert}, key={key}, {versions})");
    Ok(Some(Arc::new(tls)))
}
