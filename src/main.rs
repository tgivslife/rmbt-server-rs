// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use log::{error, info};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rmbt_server::config::parser::parse_cli;
use rmbt_server::events::EventSink;
use rmbt_server::logger;
use rmbt_server::server::Server;

fn main() {
    // Build the async runtime explicitly rather than via `#[tokio::main]`.
    // `run` reports every failure at the point it occurs with a dedicated,
    // human-readable message (a CLI/config message on stderr, or a logged
    // `error!` for startup failures). On failure we just exit with a non-zero
    // code — we deliberately do NOT re-print the error or dump a stack trace,
    // which is what returning `anyhow::Result` from `main` would do.
    let runtime = tokio::runtime::Runtime::new().expect("failed to create tokio runtime");
    if runtime.block_on(run()).is_err() {
        std::process::exit(1);
    }
}

/// Startup and run the server. Returns `Err(())` if the process should exit with
/// a failure code; the underlying error has already been reported to the user.
#[expect(clippy::unused_async, reason = "tokio::spawn needs a runtime")]
async fn run() -> Result<(), ()> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // All configuration comes from the command line.
    // Returns None if --help or --version was printed.
    // (Logging is not yet initialised here, so report on stderr.)
    let Some(cli) = parse_cli(&args).map_err(|e| eprintln!("error: {e}"))? else {
        return Ok(());
    };
    let config = cli.config;

    // Initialise logging before anything else so all startup messages appear.
    // (Still on stderr for reporting, since the logger is what just failed.)
    if config.log_level != log::LevelFilter::Off {
        logger::init(config.log_level).map_err(|e| eprintln!("error: {e}"))?;
    }

    info!("starting rmbt-server v{}", env!("RMBT_SERVER_VERSION"));
    info!(
        "version string: {}",
        rmbt_server::config::constants::GREETING.trim()
    );

    // Set up the optional UDP syslog event sink for structured per-connection logging.
    let sink = match config.syslog_target {
        Some(target) => match EventSink::new(target) {
            Ok(s) => {
                info!("syslog event logging to {target}");
                Some(Arc::new(s))
            }
            Err(e) => {
                error!("syslog target {target} unusable: {e}");
                std::process::exit(1);
            }
        },
        None => None,
    };

    let num_workers = config.num_workers;

    // Build the server (binds listeners, loads keys, starts workers).
    // Server::new already logs a dedicated `error!` for each failure path, so we
    // just propagate the exit code here without reporting the error a second time.
    let (server, tcp_listeners, tls_listeners) =
        Server::new(config, &cli.tcp_addrs, &cli.tls_addrs, sink.clone()).map_err(|_| ())?;

    if let Some(s) = &sink {
        s.startup(num_workers, tcp_listeners.len(), tls_listeners.len());
    }

    // Set up a Ctrl+C / SIGTERM handler that sets the shutdown flag.
    let shutdown = server.shutdown_signal();
    tokio::spawn(async move {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to listen for Ctrl+C");
        info!("shutdown signal received");
        shutdown.store(true, Ordering::Relaxed);
    });

    // Block on the accept loop until shutdown.
    if let Err(e) = server.run(tcp_listeners, tls_listeners) {
        error!("server error: {e}");
        return Err(());
    }

    info!("server stopped");
    Ok(())
}
