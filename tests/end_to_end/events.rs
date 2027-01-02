//! What the server sends to the syslog collector.

use std::io::Write;
use std::process::Command;

use rmbt_server::config::constants::MAX_WRITE_SIZE;
use rustls::version::TLS13;

use super::{ACCEPT, UPGRADE, UUID, measure, request, token};
use crate::support::client::Client;
use crate::support::net::{Collector, TestCert, connect, next_event};
use crate::support::program::Program;

#[test]
fn a_measurement_is_reported_to_syslog() {
    let (_, collector) = Collector::new();
    let p = Program::start(&["--syslog", &collector.addr(), "-l", "127.0.0.1:0"]);
    let (id, startup) = next_event(&collector);
    assert_eq!(id, "lifecycle");
    assert_eq!(
        (
            &startup["workers"],
            &startup["tcp_listeners"],
            &startup["tls_listeners"]
        ),
        (&4.into(), &2.into(), &1.into())
    );

    measure(&mut Client::connect(connect(p.tcp), false), &token());
    let (id, event) = next_event(&collector);
    assert_eq!(
        (id.as_str(), &event["client"], &event["tls"]),
        ("connect", &"127.0.0.*".into(), &false.into())
    );
    let (id, event) = next_event(&collector);
    assert_eq!(
        (id.as_str(), &event["result"], &event["secret"]),
        ("auth", &"accepted".into(), &"new".into())
    );
    let (id, event) = next_event(&collector);
    assert_eq!(
        (id.as_str(), &event["end"], &event["uuid"]),
        ("close", &"quit".into(), &UUID.into())
    );
    assert_eq!(
        (&event["commands"], &event["ping_count"]),
        (&3.into(), &1.into())
    );
    assert_eq!(
        (&event["dl_total_bytes"], &event["ul_total_bytes"]),
        (&8192.into(), &8192.into())
    );

    // One that leaves in the middle of a download, as the apps for phones do.
    let mut client = Client::connect(connect(p.tcp), false);
    client.send(&format!("TOKEN {}", token()));
    while client.line() != ACCEPT {}
    client.send("GETTIME 30");
    for _ in 0..1000 {
        client.chunk(4096);
    }
    drop(client);
    let (_, event) = std::iter::repeat_with(|| next_event(&collector))
        .find(|(id, _)| id == "close")
        .unwrap();
    assert_eq!(event["end"], "disconnect");
    // The last write does not count if the client leaves during it.
    let counted = event["dl_bytes"].as_u64().unwrap();
    assert!(counted + MAX_WRITE_SIZE as u64 >= 1000 * 4096, "{event}");
}

/// systemd and shells do not pass `HOSTNAME` on, containers have it.
#[test]
fn events_have_the_name_of_the_machine() {
    let machine = if cfg!(windows) {
        std::env::var("COMPUTERNAME").unwrap()
    } else {
        let output = Command::new("uname").arg("-n").output().unwrap();
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    };
    assert_ne!(machine, "");
    for (variable, name) in [
        (None, machine.as_str()),
        (Some(""), machine.as_str()),
        (Some("own-name"), "own-name"),
    ] {
        let (_, collector) = Collector::new();
        let syslog = ["--syslog", &collector.addr()];
        let _p = Program::start_with_variable("HOSTNAME", variable, &syslog);
        let event = collector.next();
        assert_eq!(event.split(' ').nth(2), Some(name), "{variable:?}: {event}");
    }
}

#[test]
fn close_events_tell_how_a_connection_ended() {
    let (_, collector) = Collector::new();
    let p = Program::start(&["--syslog", &collector.addr(), "--log-full-ip"]);
    assert_eq!(next_event(&collector).0, "lifecycle");
    for (addr, sent, end) in [
        (
            p.tcp,
            "GET /version HTTP/1.1\r\n\r\n".to_string(),
            "version",
        ),
        (
            p.tcp,
            "OPTIONS /ip HTTP/1.1\r\n\r\n".to_string(),
            "ip_check",
        ),
        (
            p.tcp,
            "GET / HTTP/1.1\r\n\r\n".to_string(),
            "upgrade_failed",
        ),
        (p.tcp, String::new(), "upgrade_disconnect"),
        (p.tcp, format!("{UPGRADE}TOKEN garbage\n"), "auth_failed"),
        (p.tcp, format!("{UPGRADE}TOKEN {}\n", token()), "disconnect"),
        (p.tcp, format!("{UPGRADE}QUIT\n"), "quit"),
        (p.tcp, UPGRADE.to_string(), "disconnect"),
        (p.tls, "GET / HTTP/1.1\r\n\r\n".to_string(), "tls_failed"),
        (p.tls, String::new(), "upgrade_disconnect"),
    ] {
        request(addr, &sent);
        let (id, event) = next_event(&collector);
        assert_eq!(
            (id.as_str(), &event["client"]),
            ("connect", &"127.0.0.1".into())
        );
        assert_eq!(next_end(&collector), end, "{sent}");
    }

    // A client that does not trust the certificate.
    let mut client = TestCert::new().client(connect(p.tls), &[&TLS13]);
    client.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap_err();
    assert_eq!(next_end(&collector), "tls_failed");

    // A WebSocket client that leaves without a closing message, before and after the login.
    let client = Client::connect(connect(p.tcp), true);
    drop(client);
    assert_eq!(next_end(&collector), "disconnect");
    let mut client = Client::connect(connect(p.tcp), true);
    client.send(&format!("TOKEN {}", token()));
    while client.line() != ACCEPT {}
    drop(client);
    assert_eq!(next_end(&collector), "disconnect");
}

/// The `end` of the next `close` event.
fn next_end(collector: &Collector) -> serde_json::Value {
    std::iter::repeat_with(|| next_event(collector))
        .find_map(|(id, mut event)| (id == "close").then(|| event["end"].take()))
        .unwrap()
}
