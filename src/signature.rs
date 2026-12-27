// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

//! The signatures (HMACs) in tokens and `/ip` answers. A signature that a client sent is only
//! compared here: always in constant time, so that the time an answer takes does not tell how
//! much of a guessed one was right.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::Sha256;
use std::net::IpAddr;

use crate::config::SecretKey;

/// The HMAC-SHA256 of `parts`, one after the other.
pub fn sha256(key: &SecretKey, parts: &[&[u8]]) -> [u8; 32] {
    hmac::<Hmac<Sha256>>(key, parts)
        .finalize()
        .into_bytes()
        .into()
}

/// True if the HMAC-SHA256 of `parts` starts with `start`, which must not be empty.
pub fn sha256_starts_with(key: &SecretKey, parts: &[&[u8]], start: &[u8]) -> bool {
    hmac::<Hmac<Sha256>>(key, parts)
        .verify_truncated_left(start)
        .is_ok()
}

/// True if `signature` is the whole HMAC-SHA1 of `message`.
pub fn sha1_matches(key: &SecretKey, message: &[u8], signature: &[u8]) -> bool {
    hmac::<Hmac<Sha1>>(key, &[message])
        .verify_slice(signature)
        .is_ok()
}

fn hmac<M: Mac + KeyInit>(key: &SecretKey, parts: &[&[u8]]) -> M {
    let mut mac = M::new_from_slice(key.key.as_bytes()).expect("HMAC accepts any key length");
    for part in parts {
        mac.update(part);
    }
    mac
}

/// An address the way it is signed: as IPv6, IPv4 as IPv4-mapped `::ffff:a.b.c.d`. Matches
/// `makeToken.py` and the control server's `RmbtUdpTokenFactory`.
pub fn mapped_ipv6(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}
