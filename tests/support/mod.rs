// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

//! Builds tokens and signatures the way the control server issues and checks them. Kept apart from the server's own
//! code on purpose, so that a mistake there does not cancel out in the tests.

pub mod client;
pub mod net;
pub mod program;

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::Sha256;

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// The v1 token: `<uuid>_<start>_<base64 HMAC-SHA1 of "<uuid>_<start>">`.
pub fn make_v1(key: &str, uuid: &str, start: i64) -> String {
    let data = format!("{uuid}_{start}");
    let mut mac = Hmac::<Sha1>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(data.as_bytes());
    format!("{data}_{}", B64.encode(mac.finalize().into_bytes()))
}

/// The bare v2 token, bound to `ip`, like makeToken.py / `RmbtUdpTokenFactory`:
/// base64 of `time(4) ‖ HMAC-SHA256(time)[..8] ‖ HMAC-SHA256(time ‖ ip16)[..4]`.
pub fn v2_bare(key: &str, ip: IpAddr, time: u32) -> String {
    let time = time.to_be_bytes();
    let time_hash = hmac_sha256(key, &time);
    let ip_hash = hmac_sha256(key, &[&time[..], &ip16(ip)[..]].concat());
    B64.encode([&time[..], &time_hash[..8], &ip_hash[..4]].concat())
}

/// The combined `<v1>_#v2#<v2>` token, as issued to a client at `ip`.
pub fn make_test_token(key: &str, open_test_uuid: &str, start: i64, ip: IpAddr) -> String {
    format!(
        "{}_#v2#{}",
        make_v1(key, open_test_uuid, start),
        v2_bare(key, ip, start as u32)
    )
}

/// The signature of an `/ip` answer: base64 of `HMAC-SHA256(ip16 ‖ uuid16)`.
pub fn ip_signature(key: &str, ip: IpAddr, open_test_uuid: &str) -> String {
    let hex = open_test_uuid.replace('-', "");
    let uuid16: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    B64.encode(hmac_sha256(key, &[&ip16(ip)[..], &uuid16[..]].concat()))
}

/// The address as IPv6, with IPv4 as `::ffff:a.b.c.d`.
fn ip16(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn hmac_sha256(key: &str, data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(data);
    mac.finalize().into_bytes().into()
}
