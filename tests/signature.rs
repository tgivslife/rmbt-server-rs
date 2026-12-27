use std::net::IpAddr;

use rmbt_server::config::SecretKey;
use rmbt_server::signature::{mapped_ipv6, sha1_matches, sha256, sha256_starts_with};

fn key(key: &str) -> SecretKey {
    SecretKey {
        key: key.into(),
        label: String::new(),
    }
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

// Test case 2 of RFC 2202 (SHA-1) and of RFC 4231 (SHA-256).
const KEY: &str = "Jefe";
const MESSAGE: &[u8] = b"what do ya want for nothing?";
const SHA1: &str = "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79";
const SHA256: &str = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";

#[test]
fn sha256_is_that_of_the_standard() {
    assert_eq!(sha256(&key(KEY), &[MESSAGE])[..], bytes(SHA256));
    // The same message in parts.
    assert_eq!(
        sha256(&key(KEY), &[&MESSAGE[..9], b"", &MESSAGE[9..]])[..],
        bytes(SHA256)
    );
}

#[test]
fn the_start_of_a_sha256_is_enough_but_all_of_it_counts() {
    let expected = bytes(SHA256);
    let check = |start: &[u8]| sha256_starts_with(&key(KEY), &[MESSAGE], start);
    for n in 1..=32 {
        let mut start = expected[..n].to_vec();
        assert!(check(&start), "{n}");
        start[n - 1] ^= 1;
        assert!(!check(&start), "{n}");
    }
    // None at all is no signature, and nothing can follow it.
    assert!(!check(b""));
    assert!(!check(&[&expected[..], b"\0"].concat()));
    // The end instead of the start.
    assert!(!check(&expected[24..]));
}

#[test]
fn a_sha1_has_to_be_complete() {
    let expected = bytes(SHA1);
    let check = |signature: &[u8]| sha1_matches(&key(KEY), MESSAGE, signature);
    assert!(check(&expected));
    for n in 0..20 {
        assert!(!check(&expected[..n]), "{n}");
        let mut changed = expected.clone();
        changed[n] ^= 1;
        assert!(!check(&changed), "{n}");
    }
    assert!(!check(&[&expected[..], b"\0"].concat()));
}

#[test]
fn another_key_or_message_does_not_match() {
    let (sha1, sha256) = (bytes(SHA1), bytes(SHA256));
    for (key, message) in [(key("jefe"), MESSAGE), (key(KEY), &MESSAGE[1..])] {
        assert!(!sha1_matches(&key, message, &sha1), "{key:?}");
        assert!(!sha256_starts_with(&key, &[message], &sha256), "{key:?}");
    }
}

#[test]
fn addresses_are_signed_as_ipv6() {
    for (given, expected) in [
        ("62.1.2.3", "00000000000000000000ffff3e010203"),
        ("::ffff:62.1.2.3", "00000000000000000000ffff3e010203"),
        ("2001:db8::1", "20010db8000000000000000000000001"),
    ] {
        let ip: IpAddr = given.parse().unwrap();
        assert_eq!(mapped_ipv6(ip)[..], bytes(expected), "{given}");
    }
}
