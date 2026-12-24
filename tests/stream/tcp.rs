use std::io::{ErrorKind, Read, Write};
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
        assert!(tcp.was_ended());
        Instant::now()
    });
    thread::sleep(Duration::from_millis(300));
    assert!(!waiting.is_finished(), "it did not wait");
    let ended = Instant::now();
    assert!(handle.end());
    let took = waiting.join().unwrap().saturating_duration_since(ended);
    assert!(took < Duration::from_secs(1), "{took:?}");
}

#[test]
fn ending_interrupts_a_read() {
    assert_ending_interrupts(|mut tcp| {
        // An error or the end of the data, depending on the system.
        assert_eq!(tcp.read(&mut [0; 1]).unwrap_or(0), 0);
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
        assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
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
    assert!(!handle.end());
    assert_eq!(client.read(&mut [0; 1]).unwrap(), 0);
}
