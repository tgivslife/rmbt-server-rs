// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use std::net::SocketAddr;

use rmbt_server::server::anonymise_addr;

#[test]
fn ipv4_drops_last_octet() {
    let addr: SocketAddr = "203.0.113.42:8080".parse().unwrap();
    assert_eq!(anonymise_addr(&addr), "203.0.113.*");
}

#[test]
fn ipv6_keeps_only_first_48_bits() {
    let addr: SocketAddr = "[2001:db8:85a3:8d3:1319:8a2e:370:7348]:443"
        .parse()
        .unwrap();
    assert_eq!(anonymise_addr(&addr), "2001:db8:85a3:*");
}

// ── Not covered by the original's tests ─────────────────────────────────────────

/// As in the original: an IPv4 client on a listener for both families loses all of its address.
#[test]
fn a_mapped_ipv4_address_becomes_zeros() {
    let addr: SocketAddr = "[::ffff:203.0.113.42]:443".parse().unwrap();
    assert_eq!(anonymise_addr(&addr), "0:0:0:*");
}
