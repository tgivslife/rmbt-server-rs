// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

//! Builds tokens the way the control server issues them. Kept apart from the server's own
//! code on purpose, so that a mistake there does not cancel out in the tests.

pub mod net;

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::Sha256;

pub fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

/// The v1 token: `<uuid>_<start>_<base64 HMAC-SHA1 of "<uuid>_<start>">`.
pub fn make_v1(key: &str, uuid: &str, start: i64) -> String {
    let data = format!("{uuid}_{start}");
    let mut mac = Hmac::<Sha1>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(data.as_bytes());
    format!("{data}_{}", B64.encode(mac.finalize().into_bytes()))
}

/// The bare v2 token, bound to `ip`, like makeToken.py / RmbtUdpTokenFactory:
/// base64 of `time(4) ‖ HMAC-SHA256(time)[..8] ‖ HMAC-SHA256(time ‖ ip16)[..4]`.
pub fn v2_bare(key: &str, ip: IpAddr, time: u32) -> String {
    let ip16 = match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    let time = time.to_be_bytes();
    let hmac = |data: &[u8]| {
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
        mac.update(data);
        mac.finalize().into_bytes()
    };
    let token = [&time[..], &hmac(&time)[..8], &hmac(&[&time[..], &ip16[..]].concat())[..4]].concat();
    B64.encode(token)
}

/// The combined `<v1>_#v2#<v2>` token, as issued to a client at `ip`.
pub fn make_test_token(key: &str, open_test_uuid: &str, start: i64, ip: IpAddr) -> String {
    format!("{}_#v2#{}", make_v1(key, open_test_uuid, start), v2_bare(key, ip, start as u32))
}
