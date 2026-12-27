// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

//! The events are checked as a collector receives them: sent to a UDP socket of the test.

use std::sync::Arc;
use std::time::Duration;

use rmbt_server::events::{AuthResult, ConnInfo, ConnStats, EventSink};
use rmbt_server::protocol::greeting::Greeting;

use crate::support::net::Collector;

/// One received datagram, split into its RFC 5424 fields.
struct Event {
    pri: String,
    timestamp: String,
    hostname: String,
    app_name: String,
    procid: String,
    msgid: String,
    structured_data: String,
    body: String,
}

/// Run `send` with a sink and return the one event it sends.
fn receive(send: impl FnOnce(Arc<EventSink>)) -> Event {
    let (sink, collector) = Collector::new();
    send(Arc::new(sink));
    let frame = collector.next();
    let mut fields = frame.splitn(8, ' ').map(str::to_string);
    let mut next = || {
        fields
            .next()
            .unwrap_or_else(|| panic!("field missing in {frame}"))
    };
    Event {
        pri: next(),
        timestamp: next(),
        hostname: next(),
        app_name: next(),
        procid: next(),
        msgid: next(),
        structured_data: next(),
        body: next(),
    }
}

fn conn(id: usize, client: &str, tls: bool, sink: Arc<EventSink>) -> ConnInfo {
    ConnInfo {
        id,
        client: client.into(),
        tls,
        sink: Some(sink),
    }
}

fn close_body(stats: &ConnStats) -> String {
    let greeting = Greeting {
        uuid: "some-uuid".into(),
        token_type: "v2",
        label: "prod".into(),
    };
    let time = Duration::from_micros(18_482);
    receive(|s| conn(7, "c", true, s).report_close(Some(&greeting), time, stats, "quit")).body
}

#[test]
fn json_escapes_quotes_and_controls() {
    let e = receive(|s| s.error("bind", "a\"b\\c\n\x01"));
    assert_eq!(
        e.body,
        r#"{"event":"error","context":"bind","message":"a\"b\\c\n\u0001"}"#
    );
}

#[test]
fn json_builder_emits_object() {
    let e = receive(|s| conn(3, "203.0.113.*", true, s).report_connect());
    assert_eq!(
        e.body,
        r#"{"event":"connect","conn":3,"client":"203.0.113.*","tls":true}"#
    );
}

#[test]
fn mbps_computes_throughput() {
    // 1_000_000 bytes in 1 s = 8 Mbit/s.
    let mut s = ConnStats::new();
    s.add_download(1_000_000, 1_000_000_000);
    s.add_upload(100, 0);
    let body = close_body(&s);
    assert!(
        body.contains(r#""dl_bytes":1000000,"dl_ms":1000.000,"dl_mbps":8.000"#),
        "{body}"
    );
    assert!(
        body.contains(r#""ul_bytes":100,"ul_ms":0.000,"ul_mbps":0.000"#),
        "{body}"
    );
}

#[test]
fn stats_track_min_ping_and_totals() {
    let mut s = ConnStats::new();
    s.add_download(1000, 500);
    s.add_download(2000, 1500);
    s.add_ping(900);
    s.add_ping(300);
    assert_eq!(s.download_bytes, 3000);
    assert_eq!(s.download_ns, 2000);
    assert_eq!(s.ping_count, 2);
    assert_eq!(s.ping_min_ns, 300);
    assert_eq!(s.ping_max_ns, 900);
}

// ── Not covered by the original's tests ─────────────────────────────────────────

#[test]
fn the_envelope_follows_rfc_5424() {
    let e = receive(|s| conn(1, "198.51.100.*", false, s).report_connect());
    assert_eq!(e.pri, "<134>1"); // facility local0, severity info, version 1
    assert_eq!(e.app_name, "rmbt-server");
    assert_eq!(e.procid, std::process::id().to_string());
    assert_eq!(e.msgid, "connect");
    assert_eq!(e.structured_data, "-");
    assert_ne!(e.hostname, "");
    // e.g. 2026-06-21T12:34:56.789Z
    let shape: String = e
        .timestamp
        .chars()
        .map(|c| if c.is_ascii_digit() { '0' } else { c })
        .collect();
    assert_eq!(shape, "0000-00-00T00:00:00.000Z");
}

#[test]
fn startup_reports_version_and_listeners() {
    let e = receive(|s| s.startup(200, 1, 2));
    assert_eq!((e.pri.as_str(), e.msgid.as_str()), ("<134>1", "lifecycle"));
    let version = rmbt_server::config::constants::GREETING
        .trim()
        .strip_prefix("RMBTv")
        .unwrap();
    assert_eq!(
        e.body,
        format!(
            r#"{{"event":"startup","version":"{version}","workers":200,"tcp_listeners":1,"tls_listeners":2}}"#
        )
    );
}

#[test]
fn auth_names_the_key_or_the_reason() {
    let accepted = AuthResult::Accepted { label: "prod" };
    let ok = receive(|s| conn(1, "c", false, s).report_auth("u", "v2", accepted));
    assert_eq!((ok.pri.as_str(), ok.msgid.as_str()), ("<134>1", "auth"));
    assert_eq!(
        ok.body,
        r#"{"event":"auth","conn":1,"client":"c","uuid":"u","token":"v2","result":"accepted","secret":"prod"}"#
    );

    // A rejection is sent as a notice, one level above info.
    let rejected = AuthResult::Rejected { reason: "too_late" };
    let no = receive(|s| conn(1, "c", false, s).report_auth("u", "v1", rejected));
    assert_eq!(no.pri, "<133>1");
    assert_eq!(
        no.body,
        r#"{"event":"auth","conn":1,"client":"c","uuid":"u","token":"v1","result":"rejected","reason":"too_late"}"#
    );
}

#[test]
fn close_leaves_out_what_was_not_measured() {
    let head = r#"{"event":"close","conn":7,"uuid":"some-uuid","token":"v2","secret":"prod","tls":true,"end":"quit","duration_ms":18.482,"commands":0"#;
    assert_eq!(close_body(&ConnStats::new()), format!("{head}}}"));

    let mut s = ConnStats::default();
    s.add_ping(102_000);
    assert_eq!(
        close_body(&s),
        format!(r#"{head},"ping_count":1,"ping_min_ms":0.102,"ping_max_ms":0.102}}"#)
    );
}

#[test]
fn an_error_has_severity_error() {
    let e = receive(|s| s.error("accept", "too many open files"));
    assert_eq!((e.pri.as_str(), e.msgid.as_str()), ("<131>1", "error"));
}
