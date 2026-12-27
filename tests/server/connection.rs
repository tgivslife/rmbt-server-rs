// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use std::net::SocketAddr;

use rmbt_server::server::connection::{anonymise_addr, catch_panic};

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

#[test]
fn a_panic_becomes_an_end_reason() {
    let mut commands = 0;
    assert_eq!(catch_panic(1, || "quit"), "quit");
    let reason = catch_panic(1, || {
        commands += 1;
        panic!("on purpose, for this test")
    });
    // What was counted until then is still there for the close event.
    assert_eq!((reason, commands), ("panic", 1));
}
