// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use log::LevelFilter;
use std::fmt::{self, Display, Formatter, Write as _};
use std::io::Write as _;
use std::mem;
use std::time::{Duration, Instant};

/// Initialise the global logger with the given level filter.
///
/// Each log line is prefixed with an ISO-8601 timestamp so that log files
/// remain interpretable without an external timestamp source. It is in local time, with the
/// difference from UTC at the end. Every message is a single line, see [`OneLine`].
///
/// At trace level the WebSocket library would log each message it receives, and with it whole
/// tokens, which are enough for a measurement. So it stops at debug level.
///
/// The TLS library may only log errors. Its warnings show what a client sent, up to 300 KB for each
/// connection, which could fill the disk. Why a handshake failed is logged without them.
pub fn init(level: LevelFilter) -> anyhow::Result<()> {
    env_logger::Builder::new()
        .filter_level(level)
        .filter_module("tungstenite", level.min(LevelFilter::Debug))
        .filter_module("rustls", level.min(LevelFilter::Error))
        .format(|buf, record| {
            let ts = jiff::ZonedDateTime::now().strftime("%Y-%m-%dT%H:%M:%S%.3f%:z");
            let message = OneLine(record.args());
            writeln!(buf, "{ts} [{:<5}] {message}", record.level())
        })
        .try_init()
        .map_err(|e| anyhow::anyhow!("logger init failed: {e}"))
}

/// Keeps a message that clients can cause as often as they like from flooding the log. The first
/// one is logged, those that follow are counted, and their number is logged after each pause.
#[derive(Default)]
pub struct Sparing {
    /// When something was logged last. `None` if nothing has happened since the last pause.
    logged: Option<Instant>,
    /// How often it has happened since then.
    more: usize,
}

impl Sparing {
    pub const PAUSE: Duration = Duration::from_secs(5);

    /// It has happened. True if this one is to be logged.
    pub fn happened(&mut self, now: Instant) -> bool {
        if self.logged.is_some() {
            self.more += 1;
            return false;
        }
        self.logged = Some(now);
        true
    }

    /// To be called regularly. The number to be logged, if a pause is over and there is one.
    pub fn more(&mut self, now: Instant) -> Option<usize> {
        if now.duration_since(self.logged?) < Self::PAUSE {
            return None;
        }
        let more = mem::take(&mut self.more);
        self.logged = (more > 0).then_some(now);
        (more > 0).then_some(more)
    }
}

/// The longest word of a client that is logged in full. Every signature is longer: it has at least
/// 22 characters, or 24 with the `=` at its end.
pub const LONGEST_WORD: usize = 20;

/// What a client sent, for the log. Only the start of a long word is shown: the word may be a
/// token, or the signature of one, which is enough for a measurement.
pub fn cut_long_words(text: &str) -> String {
    let mut shown = String::new();
    for part in text.split_inclusive(char::is_whitespace) {
        let word = part.trim_end();
        if word.len() > LONGEST_WORD {
            shown.extend(word.chars().take(12));
            shown.push_str("...");
            shown.push_str(&part[word.len()..]);
        } else {
            shown.push_str(part);
        }
    }
    shown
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
