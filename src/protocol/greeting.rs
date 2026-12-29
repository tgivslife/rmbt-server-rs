// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use log::{error, info};
use std::io;
use std::time::Duration;

use crate::config::{
    Config, SecretKey,
    constants::{CHUNK_SIZE, GREETING, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE},
};
use crate::events::{AuthResult, ConnInfo};
use crate::logger::{LONGEST_WORD, cut_long_words};
use crate::protocol::token::{TokenResult, validate_token};
use crate::stream::Stream;

/// Outcome of a successful greeting, carried through to the connection's close event.
pub struct Greeting {
    /// Client UUID, taken from the (v1) token prefix — present for both v1 and v2 tokens.
    pub uuid: String,
    /// Token version that was presented: `"v1"` or `"v2"`.
    pub token_type: &'static str,
    /// Label of the secret key that validated the token (empty when token checking is off).
    pub label: String,
}

/// Run the RMBT greeting/authentication phase.
///
/// Mirrors the C reference's `handle_connection()` up to and including the
/// CHUNKSIZE line:
///
/// ```text
/// S → C:  RMBTv<version>\n
/// S → C:  ACCEPT TOKEN QUIT\n
/// C → S:  TOKEN <uuid>_<ts>_<hmac>\n
/// S → C:  OK\n                           (on success)
/// S → C:  CHUNKSIZE 4096 4096 4194304\n
/// ```
///
/// Returns a [`Greeting`] (uuid, token type, secret label) on success, `None` if the client sent
/// QUIT instead of a token, or an `io::Error` if authentication fails or the connection drops.
/// An `auth` event describing the token validity is emitted here (both on accept and on
/// rejection).
///
/// `token_sent` is called as soon as there is a token, valid or not: the client has done its part
/// then, but may have to wait until its token becomes valid.
pub fn run_greeting(
    stream: &mut Stream,
    conn: &ConnInfo,
    config: &Config,
    keys: &[SecretKey],
    token_sent: impl FnOnce(),
) -> io::Result<Option<Greeting>> {
    let conn_id = conn.id;

    // ── Send version string and token prompt ──────────────────────────────────
    stream.write_line(GREETING)?;
    stream.write_line("ACCEPT TOKEN QUIT\n")?;

    // ── Read TOKEN line ───────────────────────────────────────────────────────
    // Some clients send a blank line between the HTTP upgrade and TOKEN; skip it.
    let line = loop {
        let l = stream.read_line()?;
        if !l.trim().is_empty() {
            break l;
        }
    };

    // Parse "TOKEN <value>" — disconnect on any syntax error.
    let token_value = if let Some(rest) = line.strip_prefix("TOKEN ") {
        rest.trim()
    } else if line.trim_start().starts_with("QUIT") {
        info!("[conn {conn_id}] QUIT received instead of a token");
        stream.write_line("BYE\n")?;
        return Ok(None);
    } else {
        let shown = cut_long_words(&line);
        error!("[conn {conn_id}] expected TOKEN, got: {shown:?}");
        // Refused, even if the client does not wait for the answer. The same below.
        let _ = stream.write_line("ERR\n");
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected TOKEN line",
        ));
    };

    token_sent();

    let uuid = uuid_of(token_value).to_string();
    // The `#v2#` marker selects v2 validation; otherwise the token is v1.
    let token_type = if token_value.contains("#v2#") {
        "v2"
    } else {
        "v1"
    };

    // ── Validate HMAC + time window ───────────────────────────────────────────
    let label = if config.check_token {
        // The v2 token binds the client source address, so pass it through.
        let source_ip = stream.peer_addr().map(|sa| sa.ip());
        match validate_token(token_value, keys, conn_id, source_ip, config.v2_only) {
            TokenResult::Accepted { sleep_secs, label } => {
                info!("[conn {conn_id}] valid token; uuid={uuid} key='{label}'");
                conn.report_auth(&uuid, token_type, AuthResult::Accepted { label: &label });
                // Wait if the client connected slightly before the allowed start time.
                stream.tcp().wait(Duration::from_secs(sleep_secs))?;
                label
            }
            rejected => {
                let reason = reject_reason(&rejected);
                conn.report_auth(&uuid, token_type, AuthResult::Rejected { reason });
                let _ = stream.write_line("ERR\n");
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "token rejected",
                ));
            }
        }
    } else {
        info!("[conn {conn_id}] token NOT CHECKED; uuid={uuid}");
        conn.report_auth(&uuid, token_type, AuthResult::NotChecked);
        String::new()
    };

    // ── Acknowledge and advertise chunk size range ────────────────────────────
    stream.allow_chunks();
    stream.write_line("OK\n")?;

    let chunksize_line = format!("CHUNKSIZE {CHUNK_SIZE} {MIN_CHUNK_SIZE} {MAX_CHUNK_SIZE}\n");
    stream.write_line(&chunksize_line)?;

    Ok(Some(Greeting {
        uuid,
        token_type,
        label,
    }))
}

/// The UUID of a token, for the log and the events. The combined token starts with the v1
/// `<uuid>_...` prefix, so this yields the uuid for v2 tokens as well.
///
/// Empty if the token starts with something else. That may be its signature, which must not be
/// logged. A signature is never taken for a UUID, as it has 22 to 28 characters. Shorter names are
/// fine: with `--no-token-check` clients may use any.
fn uuid_of(token: &str) -> &str {
    let start = token.split('_').next().unwrap_or("");
    let length_fits = start.len() == 36 || start.len() <= LONGEST_WORD;
    let is_uuid = length_fits
        && start
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if is_uuid { start } else { "" }
}

/// Map a rejecting [`TokenResult`] to a short machine-readable reason code for logging.
fn reject_reason(result: &TokenResult) -> &'static str {
    match result {
        TokenResult::InvalidHmac => "invalid_hmac",
        TokenResult::InvalidIp => "invalid_ip",
        TokenResult::TooEarly { .. } => "too_early",
        TokenResult::TooLate { .. } => "too_late",
        TokenResult::ParseError => "parse_error",
        TokenResult::V2Required => "v2_required",
        TokenResult::Accepted { .. } => "accepted",
    }
}
