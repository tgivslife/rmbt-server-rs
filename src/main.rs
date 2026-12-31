// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use anyhow::Context;
use log::{Level, LevelFilter, error, info, log_enabled};
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::flag;
use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use rmbt_server::config::parser::parse_cli;
use rmbt_server::events::EventSink;
use rmbt_server::logger;
use rmbt_server::server::Server;

fn main() {
    if let Err(e) = run() {
        report(&e);
        std::process::exit(1);
    }
}

/// Say on stderr why the server ends. The log goes there as well, so when it is on, the
/// error only goes to the log.
fn report(e: &anyhow::Error) {
    if log_enabled!(Level::Error) {
        error!("{e:#}");
    } else {
        eprintln!("error: {e:#}");
    }
}

/// Ctrl+C and SIGTERM set `stop`. A second one ends the program at once.
fn stop_on_signal(stop: &Arc<AtomicBool>) -> io::Result<()> {
    for signal in [SIGINT, SIGTERM] {
        // In this order, so that the first signal finds `stop` not set yet.
        flag::register_conditional_shutdown(signal, 128 + signal, stop.clone())?;
        flag::register(signal, stop.clone())?;
    }
    Ok(())
}

/// Startup and run the server. Errors are returned, not reported: `main` does that.
fn run() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // All configuration comes from the command line.
    // Returns None if --help or --version was printed.
    let Some(cli) = parse_cli(&args)? else {
        return Ok(());
    };
    let config = cli.config;

    // Initialise logging before anything else so all startup messages appear.
    if config.log_level != LevelFilter::Off {
        logger::init(config.log_level)?;
    }

    info!("starting rmbt-server v{}", env!("RMBT_SERVER_VERSION"));
    info!(
        "version string: {}",
        rmbt_server::config::constants::GREETING.trim()
    );

    #[cfg(target_os = "linux")]
    rmbt_server::open_files::raise_limit(&config);

    // Set up the optional UDP syslog event sink for structured per-connection logging.
    let sink = match config.syslog_target {
        Some(target) => {
            let sink = EventSink::new(target)
                .with_context(|| format!("syslog target {target} unusable"))?;
            info!("syslog event logging to {target}");
            Some(Arc::new(sink))
        }
        None => None,
    };

    let num_workers = config.num_workers;

    // Build the server (binds listeners, loads keys, starts workers).
    let server = Server::new(config, &cli.tcp_addrs, &cli.tls_addrs, sink.clone())?;

    if let Some(s) = &sink {
        let listeners = &server.listeners;
        s.startup(num_workers, listeners.tcp.len(), listeners.tls.len());
    }

    stop_on_signal(&server.shutdown_signal()).context("cannot listen for signals")?;

    // Block on the accept loop until shutdown.
    server.run().context("server error")?;

    info!("server stopped");
    Ok(())
}
