use std::net::IpAddr;
use std::sync::Arc;

use rmbt_server::config::Config;
use rmbt_server::server::address_limit::{AddressLimit, Counted};

fn config(num_workers: usize, logins_per_address: Option<usize>) -> Config {
    Config {
        num_workers,
        logins_per_address,
        ..Config::default()
    }
}

fn count(limit: &Arc<AddressLimit>, ip: &str) -> Option<Counted> {
    limit.count(ip.parse::<IpAddr>().unwrap(), ip)
}

/// How many connections one address can have, tried up to 5000.
fn most(limit: &Arc<AddressLimit>) -> usize {
    let open: Vec<_> = (0..5000).map_while(|_| count(limit, "192.0.2.1")).collect();
    open.len()
}

#[test]
fn logins_may_take_a_quarter_of_the_workers_but_at_least_20() {
    for (num_workers, limit) in [(200, 50), (120, 30), (80, 20), (4, 20)] {
        let limited = AddressLimit::logins(&config(num_workers, None));
        assert_eq!(most(&limited), limit, "{num_workers}");
    }
}

#[test]
fn a_quarter_of_the_queue_is_left_for_others() {
    // Not of a very short one: there, 20 may wait as well.
    for (places, limit) in [(4096, 3072), (1600, 1200), (64, 48), (8, 20)] {
        let limited = AddressLimit::waiting(&config(200, None), places);
        assert_eq!(most(&limited), limit, "{places}");
    }
}

#[test]
fn the_option_sets_the_limit_for_logins_and_turns_off_both() {
    let both = |option| {
        let config = config(200, Some(option));
        let (logins, waiting) = (
            AddressLimit::logins(&config),
            AddressLimit::waiting(&config, 1600),
        );
        (most(&logins), most(&waiting))
    };
    assert_eq!(both(3), (3, 1200));
    assert_eq!(both(0), (5000, 5000));
}

#[test]
fn a_connection_counts_until_it_is_dropped() {
    let limit = AddressLimit::logins(&config(200, Some(2)));
    let (first, _second) = (count(&limit, "192.0.2.1"), count(&limit, "192.0.2.1"));
    // One that was refused does not count, neither now nor when it is gone.
    for _ in 0..3 {
        assert!(count(&limit, "192.0.2.1").is_none());
    }
    drop(first);
    let third = count(&limit, "192.0.2.1");
    assert!(third.is_some());
    assert!(count(&limit, "192.0.2.1").is_none());
}

#[test]
fn each_ipv4_address_and_each_ipv6_block_counts_for_itself() {
    let limit = AddressLimit::logins(&config(200, Some(1)));
    let _v4 = count(&limit, "192.0.2.1");
    let _v6 = count(&limit, "2001:db8:0:1200::1");
    for (ip, free) in [
        ("192.0.2.1", false),
        ("192.0.2.2", true),
        // The same /56, which has 256 networks, and the ones before and after it.
        ("2001:db8:0:12ff:ffff:ffff:ffff:ffff", false),
        ("2001:db8:0:11ff::1", true),
        ("2001:db8:0:1300::1", true),
    ] {
        assert_eq!(count(&limit, ip).is_some(), free, "{ip}");
    }
}
