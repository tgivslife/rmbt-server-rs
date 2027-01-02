// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use std::net::{IpAddr, Ipv4Addr};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use rmbt_server::config::SecretKey;
use rmbt_server::config::constants::{MAX_ACCEPT_EARLY, MAX_ACCEPT_LATE};
use rmbt_server::protocol::token::{Accepted, Rejected, check_ip_token, validate_token};

use crate::support::{make_test_token, make_v1, now_secs, v2_bare};

/// Where the client comes from does not matter for v1 tokens.
const ANY_IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn two_keys() -> Vec<SecretKey> {
    vec![
        SecretKey {
            key: "control-a-secret".into(),
            label: "control-a".into(),
        },
        SecretKey {
            key: "control-b-secret".into(),
            label: "control-b".into(),
        },
    ]
}

#[test]
fn ip_token_selects_the_issuing_key_not_the_first() {
    let ip: IpAddr = "62.1.2.3".parse().unwrap();
    let tok = make_test_token("control-b-secret", UUID, now_secs(), ip);
    let keys = two_keys();
    let t = check_ip_token(&tok, &keys, ip).ok().unwrap();
    assert_eq!(t.key.label, "control-b");
    assert_eq!(t.open_test_uuid, UUID);
    assert!(t.matching_ip.is_ok());
}

#[test]
fn ip_token_matching_ip_false_for_other_address() {
    let issued_for: IpAddr = "62.1.2.3".parse().unwrap();
    let tok = make_test_token("control-a-secret", UUID, now_secs(), issued_for);
    let keys = two_keys();
    let t = check_ip_token(&tok, &keys, "2001:db8::1".parse().unwrap())
        .ok()
        .unwrap();
    assert_eq!(t.key.label, "control-a");
    assert!(t.matching_ip.is_err());
}

#[test]
fn ip_token_v1_only_or_broken_v2_is_not_matching_ip() {
    let ip: IpAddr = "62.1.2.3".parse().unwrap();
    let v1 = make_v1("control-a-secret", UUID, now_secs());
    assert!(
        check_ip_token(&v1, &two_keys(), ip)
            .ok()
            .unwrap()
            .matching_ip
            .is_err()
    );
    let broken = format!("{v1}_#v2#notbase64!");
    assert!(
        check_ip_token(&broken, &two_keys(), ip)
            .ok()
            .unwrap()
            .matching_ip
            .is_err()
    );
    // v2 issued with a different key than v1 does not count.
    let other = make_test_token("control-b-secret", UUID, now_secs(), ip);
    let mixed = format!("{v1}_#v2#{}", other.split_once("_#v2#").unwrap().1);
    assert!(
        check_ip_token(&mixed, &two_keys(), ip)
            .ok()
            .unwrap()
            .matching_ip
            .is_err()
    );
}

#[test]
fn ip_token_with_a_changed_v2_signature_is_not_matching_ip() {
    let ip: IpAddr = "62.1.2.3".parse().unwrap();
    let (now, keys) = (now_secs(), two_keys());
    let v1 = make_v1("control-a-secret", UUID, now);
    let matching_ip = |v2: &[u8]| {
        let token = format!("{v1}_#v2#{}", B64.encode(v2));
        check_ip_token(&token, &keys, ip)
            .unwrap()
            .matching_ip
            .is_ok()
    };
    let v2 = B64.decode(v2_bare("control-a-secret", ip, now as u32));
    let mut v2 = v2.unwrap();
    assert!(matching_ip(&v2));
    for i in 0..16 {
        v2[i] ^= 1;
        assert!(!matching_ip(&v2), "{i}");
        v2[i] ^= 1;
    }
}

#[test]
fn ip_token_rejects_invalid_v1() {
    let ip: IpAddr = "62.1.2.3".parse().unwrap();
    let unknown = make_test_token("unknown-secret", UUID, now_secs(), ip);
    assert!(matches!(
        check_ip_token(&unknown, &two_keys(), ip),
        Err(Rejected::InvalidHmac)
    ));
    let late = make_test_token(
        "control-a-secret",
        UUID,
        now_secs() - MAX_ACCEPT_LATE - 5,
        ip,
    );
    assert!(matches!(
        check_ip_token(&late, &two_keys(), ip),
        Err(Rejected::TooLate(_))
    ));
    let early = make_test_token(
        "control-a-secret",
        UUID,
        now_secs() + MAX_ACCEPT_EARLY + 5,
        ip,
    );
    assert!(matches!(
        check_ip_token(&early, &two_keys(), ip),
        Err(Rejected::TooEarly(_))
    ));
    assert!(matches!(
        check_ip_token("garbage", &two_keys(), ip),
        Err(Rejected::ParseError(_))
    ));
    // A valid v2 part cannot stand in for a broken v1 part.
    let tok = make_test_token("control-a-secret", UUID, now_secs(), ip);
    let v2 = tok.split_once("_#v2#").unwrap().1;
    let forged = format!("{UUID}_{}_bogus_#v2#{v2}", now_secs());
    assert!(matches!(
        check_ip_token(&forged, &two_keys(), ip),
        Err(Rejected::InvalidHmac)
    ));
}

const SEED: &str = "topsecret";

fn keys(k: &str) -> Vec<SecretKey> {
    vec![SecretKey {
        key: k.to_string(),
        label: "test".to_string(),
    }]
}

/// Wrap a bare v2 token in the control server's combined form: `<v1>_#v2#<bare>`.
/// The v1 prefix (underscores and all) is ignored by v2 validation.
fn wrap_v2(bare: &str) -> String {
    format!("8723358c-2037-4029-a70c-91e5d9d35cf3_1700000000_v1hmac_#v2#{bare}")
}

/// The full combined token the control server issues for a v2-capable session.
fn make_v2(seed: &str, ip: IpAddr, time: u32) -> String {
    wrap_v2(&v2_bare(seed, ip, time))
}

const UUID: &str = "8723358c-2037-4029-a70c-91e5d9d35cf3";

#[test]
fn v2_correct_ipv4_accepted() {
    let ip = IpAddr::V4(Ipv4Addr::new(62, 1, 2, 3));
    let tok = make_v2(SEED, ip, now_secs() as u32);
    assert!(validate_token(&tok, &keys(SEED), ip, false).is_ok());
}

#[test]
fn v2_correct_ipv6_accepted() {
    let ip = "2001:db8::1".parse::<IpAddr>().unwrap();
    let tok = make_v2(SEED, ip, now_secs() as u32);
    assert!(validate_token(&tok, &keys(SEED), ip, false).is_ok());
}

#[test]
fn v2_wrong_ipv4_rejected() {
    let issued_for = IpAddr::V4(Ipv4Addr::new(62, 1, 2, 3));
    let connecting = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    let tok = make_v2(SEED, issued_for, now_secs() as u32);
    // time HMAC matches the key, but the connecting IP does not → InvalidIp (not InvalidHmac)
    assert!(matches!(
        validate_token(&tok, &keys(SEED), connecting, false),
        Err(Rejected::InvalidIp)
    ));
}

#[test]
fn v2_wrong_ipv6_rejected() {
    let issued_for = "2001:db8::1".parse::<IpAddr>().unwrap();
    let connecting = "2001:db8::2".parse::<IpAddr>().unwrap();
    let tok = make_v2(SEED, issued_for, now_secs() as u32);
    assert!(matches!(
        validate_token(&tok, &keys(SEED), connecting, false),
        Err(Rejected::InvalidIp)
    ));
}

#[test]
fn v2_ipv4_token_from_ipv6_rejected() {
    // issued for an IPv4 address but the client connects from a (non-mapped) IPv6 → InvalidIp
    let issued_for = IpAddr::V4(Ipv4Addr::new(62, 1, 2, 3));
    let connecting = "2001:db8::1".parse::<IpAddr>().unwrap();
    let tok = make_v2(SEED, issued_for, now_secs() as u32);
    assert!(matches!(
        validate_token(&tok, &keys(SEED), connecting, false),
        Err(Rejected::InvalidIp)
    ));
}

#[test]
fn v2_wrong_key_rejected() {
    let ip = IpAddr::V4(Ipv4Addr::new(62, 1, 2, 3));
    let tok = make_v2(SEED, ip, now_secs() as u32);
    assert!(matches!(
        validate_token(&tok, &keys("othersecret"), ip, false),
        Err(Rejected::InvalidHmac)
    ));
}

#[test]
fn v2_too_late_rejected() {
    let ip = IpAddr::V4(Ipv4Addr::new(62, 1, 2, 3));
    let tok = make_v2(SEED, ip, (now_secs() - 1000) as u32);
    assert!(matches!(
        validate_token(&tok, &keys(SEED), ip, false),
        Err(Rejected::TooLate(_))
    ));
}

#[test]
fn v2_too_early_rejected() {
    let ip = IpAddr::V4(Ipv4Addr::new(62, 1, 2, 3));
    let tok = make_v2(SEED, ip, (now_secs() + 1000) as u32);
    assert!(matches!(
        validate_token(&tok, &keys(SEED), ip, false),
        Err(Rejected::TooEarly(_))
    ));
}

#[test]
fn v1_still_accepted_by_default() {
    let tok = make_v1(SEED, UUID, now_secs());
    assert!(validate_token(&tok, &keys(SEED), ANY_IP, false).is_ok());
}

#[test]
fn v1_rejected_in_v2_only_mode() {
    let tok = make_v1(SEED, UUID, now_secs());
    assert!(matches!(
        validate_token(&tok, &keys(SEED), ANY_IP, true),
        Err(Rejected::V2Required)
    ));
}

#[test]
fn v2_accepted_in_v2_only_mode() {
    let ip = IpAddr::V4(Ipv4Addr::new(62, 1, 2, 3));
    let tok = make_v2(SEED, ip, now_secs() as u32);
    assert!(validate_token(&tok, &keys(SEED), ip, true).is_ok());
}

#[test]
fn ipv4_mapped_ipv6_matches_v4() {
    // An IPv4 client seen as ::ffff:a.b.c.d (V6) hashes the same as the V4 form.
    let v4 = IpAddr::V4(Ipv4Addr::new(62, 1, 2, 3));
    let mapped = "::ffff:62.1.2.3".parse::<IpAddr>().unwrap();
    for (issued_for, connecting) in [(v4, mapped), (mapped, v4)] {
        let tok = make_v2(SEED, issued_for, now_secs() as u32);
        assert!(validate_token(&tok, &keys(SEED), connecting, false).is_ok());
    }
}

// ── Golden interop vectors ──────────────────────────────────────────────────
// Produced by the Python reference (makeToken.py) / control-server
// RmbtUdpTokenFactory for seed="topsecret", time=1700000000, ip=62.1.2.3.
// They pin the on-the-wire format across implementations. The timestamp is in
// the past, so the full validation ends in TooLate — which also proves the HMAC
// (v2: HMAC + IP) was accepted, since those are checked before the window.

const V2_GOLDEN: &str = "ZVPxAEzErM6+VBk3HmTzPw==";
const V1_GOLDEN: &str =
    "8723358c-2037-4029-a70c-91e5d9d35cf3_1700000000_Q+55pZ/JOQgjMe49FlelxsfCxqA=";

#[test]
fn v2_golden_vector_is_byte_compatible_with_reference() {
    let ip = IpAddr::V4(Ipv4Addr::new(62, 1, 2, 3));
    assert_eq!(v2_bare(SEED, ip, 1_700_000_000), V2_GOLDEN);
}

#[test]
fn v2_golden_token_crypto_valid_but_old() {
    let ip = IpAddr::V4(Ipv4Addr::new(62, 1, 2, 3));
    assert!(matches!(
        validate_token(&wrap_v2(V2_GOLDEN), &keys(SEED), ip, false),
        Err(Rejected::TooLate(_))
    ));
}

#[test]
fn combined_token_ignores_v1_prefix_and_uses_v2() {
    // a bogus v1 prefix is fine as long as the #v2# part is valid
    let ip = IpAddr::V4(Ipv4Addr::new(62, 1, 2, 3));
    let tok = format!(
        "garbage_not_a_real_v1_token_#v2#{}",
        v2_bare(SEED, ip, now_secs() as u32)
    );
    assert!(validate_token(&tok, &keys(SEED), ip, false).is_ok());
}

#[test]
fn v1_golden_token_crypto_valid_but_old() {
    assert!(matches!(
        validate_token(V1_GOLDEN, &keys(SEED), ANY_IP, false),
        Err(Rejected::TooLate(_))
    ));
}

// ── Not covered by the original's tests ─────────────────────────────────────────

/// The signature is compared as bytes, but only its usual spelling counts.
#[test]
fn v1_signature_has_only_one_spelling() {
    let result = |token: &str| validate_token(token, &keys(SEED), ANY_IP, false);
    assert!(matches!(result(V1_GOLDEN), Err(Rejected::TooLate(_))));

    let (signed, signature) = V1_GOLDEN.rsplit_once('_').unwrap();
    let start = signature.strip_suffix("A=").unwrap();
    for other in [
        // The last letter before the "=" has two bits to spare.
        format!("{start}B="),
        format!("{start}A"),
        format!("{start}A=="),
        format!("{signature}\r"),
        format!(" {signature}"),
        signature.replace('+', "-").replace('/', "_"),
        String::new(),
        // The first 15 bytes.
        signature[..20].to_string(),
    ] {
        let token = format!("{signed}_{other}");
        assert!(
            matches!(result(&token), Err(Rejected::InvalidHmac)),
            "{token:?}"
        );
    }
}

/// Each byte of a signature counts, the last one as much as the first.
#[test]
fn a_changed_signature_is_rejected() {
    let ip: IpAddr = "62.1.2.3".parse().unwrap();
    let result = |token: &str| validate_token(token, &keys(SEED), ip, false);

    let (signed, signature) = V1_GOLDEN.rsplit_once('_').unwrap();
    for i in 0..20 {
        let mut bytes = B64.decode(signature).unwrap();
        bytes[i] ^= 1;
        let token = format!("{signed}_{}", B64.encode(bytes));
        assert!(matches!(result(&token), Err(Rejected::InvalidHmac)), "{i}");
    }
    for i in 0..16 {
        let mut bytes = B64.decode(V2_GOLDEN).unwrap();
        bytes[i] ^= 1;
        let result = result(&wrap_v2(&B64.encode(bytes)));
        // Time and its signature, then that of the address.
        let expected = if i < 12 {
            matches!(result, Err(Rejected::InvalidHmac))
        } else {
            matches!(result, Err(Rejected::InvalidIp))
        };
        assert!(expected, "{i}: {result:?}");
    }
}

/// Nothing may be missing or follow, not even after 16 correct bytes.
#[test]
fn a_v2_token_has_16_bytes() {
    let ip: IpAddr = "62.1.2.3".parse().unwrap();
    let v1 = make_v1(SEED, UUID, now_secs());
    let valid = v2_bare(SEED, ip, now_secs() as u32);
    let bytes = B64.decode(&valid).unwrap();
    let longer = [&bytes[..], &[0]].concat();
    for (v2, is_valid) in [
        (valid.clone(), true),
        (String::new(), false),
        (B64.encode(&bytes[..15]), false),
        (B64.encode(longer), false),
        (format!("{valid} "), false),
        (valid.replace("==", ""), false),
    ] {
        let token = format!("{v1}_#v2#{v2}");
        let result = validate_token(&token, &keys(SEED), ip, false);
        let malformed = matches!(result, Err(Rejected::ParseError(_)));
        assert_eq!((result.is_ok(), malformed), (is_valid, !is_valid), "{v2:?}");
        // For /ip it only means that the address is not confirmed.
        let keys = keys(SEED);
        let checked = check_ip_token(&token, &keys, ip).ok().unwrap();
        assert_eq!(checked.matching_ip.is_ok(), is_valid, "{v2:?}");
    }
}

#[test]
fn a_malformed_token_gets_the_reason() {
    let now = now_secs();
    for (token, reason) in [
        ("garbage".to_string(), "expected 3 parts"),
        (format!("{UUID}0_{now}_x"), "wrong length of UUID or time"),
        (format!("{UUID}_000{now}_x"), "wrong length of UUID or time"),
        (format!("{UUID}_12x4_x"), "the time is not a number"),
        (format!("{UUID}__x"), "the time is not a number"),
        (wrap_v2("!"), "v2 is not base64"),
        (wrap_v2("AAAA"), "v2 does not have 16 bytes"),
    ] {
        let rejected = validate_token(&token, &keys(SEED), ANY_IP, false).unwrap_err();
        assert_eq!(rejected.to_string(), format!("malformed, {reason}"));
    }
}

#[test]
fn the_label_is_that_of_the_matching_key() {
    let ip: IpAddr = "62.1.2.3".parse().unwrap();
    let v1 = make_v1("control-b-secret", UUID, now_secs());
    let v2 = make_v2("control-b-secret", ip, now_secs() as u32);
    for tok in [v1, v2] {
        match validate_token(&tok, &two_keys(), ip, false) {
            Ok(Accepted { label, .. }) => assert_eq!(label, "control-b"),
            other => panic!("{tok}: {other:?}"),
        }
    }
}

#[test]
fn an_early_client_is_told_how_long_to_wait() {
    // One second of slack, as the clock may tick between the two calls.
    for (start_in, expected) in [(10, 9..=10), (0, 0..=0), (-30, 0..=0)] {
        let tok = make_v1(SEED, UUID, now_secs() + start_in);
        match validate_token(&tok, &keys(SEED), ANY_IP, false) {
            Ok(Accepted { sleep_secs, .. }) => {
                assert!(expected.contains(&sleep_secs), "{start_in}: {sleep_secs}");
            }
            other => panic!("{start_in}: {other:?}"),
        }
    }
}
