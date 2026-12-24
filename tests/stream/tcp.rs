use std::io::{Read, Write};
use std::thread;
use std::time::{Duration, Instant};

use rmbt_server::stream::Tcp;

use crate::support::net::tcp_pair;

/// Run `wait` in a thread, end its connection, and expect it to come back at once.
fn assert_ending_interrupts(wait: impl FnOnce(Tcp) + Send + 'static) {
    let (_client, server) = tcp_pair();
    let tcp = Tcp::from(server);
    let handle = tcp.handle();
    let waiting = thread::spawn(move || {
        wait(tcp.clone());
        assert_eq!(tcp.end_reason(), Some("some reason"));
        Instant::now()
    });
    thread::sleep(Duration::from_millis(300));
    assert!(!waiting.is_finished(), "it did not wait");
    let ended = Instant::now();
    assert!(handle.end("some reason"));
    let took = waiting.join().unwrap().saturating_duration_since(ended);
    assert!(took < Duration::from_secs(1), "{took:?}");
}

#[test]
fn ending_interrupts_a_read() {
    assert_ending_interrupts(|mut tcp| {
        let error = tcp.read(&mut [0; 1]).unwrap_err();
        assert_eq!(error.to_string(), "ended by the server: some reason");
    });
}

#[test]
fn ending_interrupts_a_write() {
    assert_ending_interrupts(|mut tcp| {
        // The client does not read, so this waits once the buffers are full.
        while tcp.write(&[0; 16384]).is_ok_and(|n| n > 0) {}
    });
}

#[test]
fn ending_interrupts_a_pause() {
    assert_ending_interrupts(|tcp| {
        let error = tcp.wait(Duration::from_secs(20)).unwrap_err();
        assert_eq!(error.to_string(), "ended by the server: some reason");
    });
}

#[test]
fn a_pause_takes_its_time() {
    let tcp = Tcp::from(tcp_pair().1);
    for time in [Duration::ZERO, Duration::from_millis(250)] {
        let start = Instant::now();
        tcp.wait(time).unwrap();
        assert!(start.elapsed() >= time);
    }
}

#[test]
fn a_handle_does_not_keep_the_connection_open() {
    let (mut client, server) = tcp_pair();
    let tcp = Tcp::from(server);
    let handle = tcp.handle();
    let second = tcp.clone();
    drop(tcp);
    assert!(handle.is_open());
    drop(second);
    assert!(!handle.is_open());
    assert!(!handle.end("some reason"));
    assert_eq!(client.read(&mut [0; 1]).unwrap(), 0);
}
#[test]
fn a_connection_is_overdue_after_its_time_limit() {
    let tcp = Tcp::from(tcp_pair().1);
    let handle = tcp.handle();
    let check_after = |ms| {
        thread::sleep(Duration::from_millis(ms));
        handle.end_if_overdue();
        tcp.end_reason()
    };
    assert_eq!(check_after(0), None);
    tcp.set_time_limit(Some(Duration::from_millis(50)));
    tcp.set_time_limit(None);
    assert_eq!(check_after(100), None);
    tcp.set_time_limit(Some(Duration::from_secs(20)));
    assert_eq!(check_after(100), None);
    tcp.set_time_limit(Some(Duration::from_millis(50)));
    assert_eq!(check_after(100), Some("timeout"));
    // The first reason counts.
    assert!(handle.end("shutdown"));
    assert_eq!(tcp.end_reason(), Some("timeout"));
}
/// The socket's own limit, for a single read or write.
#[test]
fn too_long_a_silence_is_a_timeout() {
    let limit = Some(Duration::from_millis(100));
    let (_client, server) = tcp_pair();
    server.set_read_timeout(limit).unwrap();
    let mut tcp = Tcp::from(server);
    let error = tcp.read(&mut [0; 1]).unwrap_err();
    assert_eq!(error.to_string(), "ended by the server: timeout");
    assert_eq!(tcp.end_reason(), Some("timeout"));

    let (_client, server) = tcp_pair();
    server.set_write_timeout(limit).unwrap();
    let mut tcp = Tcp::from(server);
    let error = loop {
        // The client does not read, so this fails once the buffers are full.
        if let Err(e) = tcp.write(&[0; 16384]) {
            break e;
        }
    };
    assert_eq!(error.to_string(), "ended by the server: timeout");
    assert_eq!(tcp.end_reason(), Some("timeout"));
}
