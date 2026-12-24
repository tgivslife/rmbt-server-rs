// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use anyhow::Context;
use log::{Level, LevelFilter, error, info, log_enabled};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rmbt_server::config::parser::parse_cli;
use rmbt_server::events::EventSink;
use rmbt_server::logger;
use rmbt_server::server::Server;

fn main() {
    // Build the async runtime explicitly rather than via `#[tokio::main]`, to report
    // an error the way `report` does and not as a dump of `anyhow::Error`.
    let runtime = tokio::runtime::Runtime::new().expect("failed to create tokio runtime");
    if let Err(e) = runtime.block_on(run()) {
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

/// Startup and run the server. Errors are returned, not reported: `main` does that.
#[expect(clippy::unused_async, reason = "tokio::spawn needs a runtime")]
async fn run() -> anyhow::Result<()> {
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
    let (server, tcp_listeners, tls_listeners) =
        Server::new(config, &cli.tcp_addrs, &cli.tls_addrs, sink.clone())?;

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
    server
        .run(tcp_listeners, tls_listeners)
        .context("server error")?;

    info!("server stopped");
    Ok(())
}
