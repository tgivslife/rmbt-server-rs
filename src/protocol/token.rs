// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

//! Checks tokens. Nothing is logged here: the result says everything, and the caller knows the
//! connection.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use std::fmt::{self, Display, Formatter};
use std::net::IpAddr;
use std::slice;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{
    SecretKey,
    constants::{MAX_ACCEPT_EARLY, MAX_ACCEPT_LATE},
};
use crate::logger::LONGEST_WORD;
use crate::signature::{self, mapped_ipv6};

/// Between the v1 and the v2 part of a token. `#` is not in the base64 alphabet.
const V2_MARKER: &str = "#v2#";

/// A valid token.
#[derive(Debug)]
pub struct Accepted {
    /// How long the caller should wait before it goes on, as the client connected slightly early.
    pub sleep_secs: u64,
    /// Label of the key that the token was issued with.
    pub label: String,
}

/// Why a token is refused. As text it is the reason for the log.
#[derive(Debug)]
pub enum Rejected {
    /// It does not look like a token.
    ParseError(&'static str),
    /// It was not issued with any of the keys.
    InvalidHmac,
    /// It was issued for another address (v2 only).
    InvalidIp,
    /// How many seconds early the client is, more than `MAX_ACCEPT_EARLY`.
    TooEarly(i64),
    /// How many seconds late the client is, more than `MAX_ACCEPT_LATE`.
    TooLate(i64),
    /// There is no v2 part, but one is needed.
    V2Required,
}

impl Display for Rejected {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParseError(what) => write!(f, "malformed, {what}"),
            Self::InvalidHmac => write!(f, "HMAC mismatch"),
            Self::InvalidIp => write!(f, "source IP does not match token"),
            Self::TooEarly(seconds) => write!(
                f,
                "token not valid yet: client is {seconds}s early (max {MAX_ACCEPT_EARLY})"
            ),
            Self::TooLate(seconds) => write!(
                f,
                "token expired: client is {seconds}s late (max {MAX_ACCEPT_LATE})"
            ),
            Self::V2Required => write!(f, "no v2 part"),
        }
    }
}

/// The UUID of a token, for the log and the events. The combined token starts with the v1
/// `<uuid>_...` prefix, so this yields the uuid for v2 tokens as well.
///
/// Empty if the token starts with something else. That may be its signature, which must not be
/// logged. A signature is never taken for a UUID, as it has 22 to 28 characters. Shorter names are
/// fine: with `--no-token-check` clients may use any.
pub fn uuid_of(token: &str) -> &str {
    let start = token.split('_').next().unwrap_or("");
    let length_fits = start.len() == 36 || start.len() <= LONGEST_WORD;
    let is_uuid = length_fits
        && start
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if is_uuid { start } else { "" }
}

/// The version of a token, for the log and the events.
pub fn version_of(token: &str) -> &'static str {
    if token.contains(V2_MARKER) {
        "v2"
    } else {
        "v1"
    }
}

/// Check the token of a measurement. The control server issues `<v1>_#v2#<v2>`, where:
///
/// **v1** (legacy) is `<UUID>_<UNIX_TIMESTAMP>_<BASE64_HMAC_SHA1>`, the HMAC-SHA1 of
/// `UUID_TIMESTAMP`. Some control servers issue only this part.
///
/// **v2** (`open-rmbt-udp-ping` schema) is base64 of 16 bytes
/// `time(4 BE) ‖ HMAC-SHA256(key, time)[0..8] ‖ HMAC-SHA256(key, time ‖ ip16)[0..4]`,
/// where `time` is the low 32 bits of the Unix start time and `ip16` is the client
/// source address as IPv4-mapped IPv6.
///
/// With a v2 part only that is checked, also against `source_ip`, the address that the connection
/// comes from. With `v2_only` a token without one is refused. All keys are tried, so that they can
/// be replaced one after the other.
pub fn validate_token(
    token: &str,
    keys: &[SecretKey],
    source_ip: IpAddr,
    v2_only: bool,
) -> Result<Accepted, Rejected> {
    let (start_time, key) = match token.split_once(V2_MARKER) {
        Some((_, v2)) => check_v2(v2, keys, source_ip)?,
        None if v2_only => return Err(Rejected::V2Required),
        None => {
            let (_, start_time, key) = check_v1(token, keys)?;
            (start_time, key)
        }
    };
    let seconds_early = check_time(start_time)?;
    Ok(Accepted {
        // Negative when the client is late: then there is nothing to wait for.
        sleep_secs: u64::try_from(seconds_early).unwrap_or(0),
        label: key.label.clone(),
    })
}

/// A valid token that was sent to `/ip`.
pub struct IpToken<'k> {
    /// The key that validated the v1 token; it signs the `/ip` answer.
    pub key: &'k SecretKey,
    /// The open test UUID at the start of the v1 token (canonical text, no "O").
    pub open_test_uuid: String,
    /// Whether the v2 part, checked with the same key, was issued for the address that this server
    /// sees, and if not, why.
    pub matching_ip: Result<(), Rejected>,
}

/// Check a token sent to `/ip`. The v1 part must be valid, as for a measurement: it identifies the
/// key, which also signs the answer. The v2 part is checked with that same key, and never causes a
/// refusal. An early client is answered right away.
pub fn check_ip_token<'k>(
    token: &str,
    keys: &'k [SecretKey],
    source_ip: IpAddr,
) -> Result<IpToken<'k>, Rejected> {
    let (v1, v2) = match token.split_once("_#v2#") {
        Some((v1, v2)) => (v1, Some(v2)),
        None => (token, None),
    };
    let (uuid, start_time, key) = check_v1(v1, keys)?;
    check_time(start_time)?;
    let matching_ip = match v2 {
        Some(v2) => check_v2(v2, slice::from_ref(key), source_ip).map(|_| ()),
        None => Err(Rejected::V2Required),
    };
    Ok(IpToken {
        key,
        open_test_uuid: uuid.to_string(),
        matching_ip,
    })
}

/// Find the key that a v1 token was issued with. Returns the UUID, the start time and that key.
fn check_v1<'t, 'k>(
    token: &'t str,
    keys: &'k [SecretKey],
) -> Result<(&'t str, i64, &'k SecretKey), Rejected> {
    // The UUID has hyphens, not underscores.
    let parts: Vec<&str> = token.splitn(3, '_').collect();
    let &[uuid, time, signature] = parts.as_slice() else {
        return Err(Rejected::ParseError("expected 3 parts"));
    };
    if uuid.len() != 36 || time.len() > 12 {
        return Err(Rejected::ParseError("wrong length of UUID or time"));
    }
    let start_time = time
        .parse()
        .map_err(|_| Rejected::ParseError("the time is not a number"))?;

    let signed = format!("{uuid}_{time}");
    // What is not base64 is no signature of any key.
    let signature = B64.decode(signature).map_err(|_| Rejected::InvalidHmac)?;
    let key = keys
        .iter()
        .find(|key| signature::sha1_matches(key, signed.as_bytes(), &signature))
        .ok_or(Rejected::InvalidHmac)?;
    Ok((uuid, start_time, key))
}

/// Find the key that a v2 token was issued with, and check the address. Returns the start time and
/// that key.
fn check_v2<'k>(
    v2: &str,
    keys: &'k [SecretKey],
    source_ip: IpAddr,
) -> Result<(i64, &'k SecretKey), Rejected> {
    let bytes = B64
        .decode(v2)
        .map_err(|_| Rejected::ParseError("v2 is not base64"))?;
    let bytes: [u8; 16] = bytes
        .try_into()
        .map_err(|_| Rejected::ParseError("v2 does not have 16 bytes"))?;
    let (time, time_hmac, ip_hmac) = (&bytes[..4], &bytes[4..12], &bytes[12..]);

    let key = keys
        .iter()
        .find(|key| signature::sha256_starts_with(key, &[time], time_hmac))
        .ok_or(Rejected::InvalidHmac)?;
    if !signature::sha256_starts_with(key, &[time, &mapped_ipv6(source_ip)], ip_hmac) {
        return Err(Rejected::InvalidIp);
    }
    let time_u32 = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    Ok((reconstruct_time(time_u32, now_secs()), key))
}

/// Whether the client comes at the right time. Returns how many seconds early it is, which is
/// negative if it is late.
fn check_time(start_time: i64) -> Result<i64, Rejected> {
    let seconds_early = start_time - now_secs();
    if seconds_early > MAX_ACCEPT_EARLY {
        return Err(Rejected::TooEarly(seconds_early));
    }
    if -seconds_early > MAX_ACCEPT_LATE {
        return Err(Rejected::TooLate(-seconds_early));
    }
    Ok(seconds_early)
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_secs()
        .cast_signed()
}

/// Map the 32-bit token time back to an absolute Unix time near `now`, handling
/// the 2^32-second wrap.
fn reconstruct_time(time_u32: u32, now: i64) -> i64 {
    const PERIOD: i64 = 1i64 << 32;
    let mut t = (now & !0xFFFF_FFFFi64) | i64::from(time_u32);
    if t - now > PERIOD / 2 {
        t -= PERIOD;
    } else if now - t > PERIOD / 2 {
        t += PERIOD;
    }
    t
}
