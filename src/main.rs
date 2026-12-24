// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use log::info;

use rmbt_server::config::parser::parse_cli;
use rmbt_server::logger;

fn main() {
    if run().is_err() {
        std::process::exit(1);
    }
}

/// Startup. Returns `Err(())` if the process should exit with a failure code; the
/// underlying error has already been reported to the user.
fn run() -> Result<(), ()> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // All configuration comes from the command line.
    // Returns None if --help or --version was printed.
    // (Logging is not yet initialised here, so report on stderr.)
    let cli = match parse_cli(&args).map_err(|e| eprintln!("error: {e}"))? {
        Some(c) => c,
        None    => return Ok(()),
    };
    let config = cli.config;

    // Initialise logging before anything else so all startup messages appear.
    // (Still on stderr for reporting, since the logger is what just failed.)
    if config.log_level != log::LevelFilter::Off {
        logger::init(config.log_level).map_err(|e| eprintln!("error: {e}"))?;
    }

    info!("starting rmbt-server v{}", env!("RMBT_SERVER_VERSION"));
    info!("version string: {}", rmbt_server::config::constants::GREETING.trim());

    Ok(())
}
