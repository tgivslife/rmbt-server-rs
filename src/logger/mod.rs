// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use log::LevelFilter;
use std::fmt::{self, Display, Formatter, Write as _};
use std::io::Write as _;

/// Initialise the global logger with the given level filter.
///
/// Each log line is prefixed with an ISO-8601 timestamp so that log files
/// remain interpretable without an external timestamp source. Every message is a single line,
/// see [`OneLine`].
///
/// At trace level the WebSocket library would log each message it receives, and with it whole
/// tokens, which are enough for a measurement. So it stops at debug level.
pub fn init(level: LevelFilter) -> anyhow::Result<()> {
    env_logger::Builder::new()
        .filter_level(level)
        .filter_module("tungstenite", level.min(LevelFilter::Debug))
        .format(|buf, record| {
            let ts = jiff::ZonedDateTime::now().strftime("%Y-%m-%dT%H:%M:%S%.3f");
            let message = OneLine(record.args());
            writeln!(buf, "{ts} [{:<5}] {message}", record.level())
        })
        .try_init()
        .map_err(|e| anyhow::anyhow!("logger init failed: {e}"))
}

/// Shows control and other invisible characters as `\n` or `\u{1b}`. Much of what is logged comes
/// from clients, which could otherwise add lines of their own, or change what a terminal shows.
pub struct OneLine<T>(pub T);

impl<T: Display> Display for OneLine<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(Escaped(f), "{}", self.0)
    }
}

struct Escaped<'a, 'b>(&'a mut Formatter<'b>);

impl fmt::Write for Escaped<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        text.chars().try_for_each(|c| match c {
            // These are harmless, but `escape_debug` puts a backslash before them.
            '"' | '\'' | '\\' => self.0.write_char(c),
            _ => write!(self.0, "{}", c.escape_debug()),
        })
    }
}
