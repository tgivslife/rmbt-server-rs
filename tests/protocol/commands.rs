use std::collections::HashSet;
use std::io::{self, ErrorKind};
use std::thread;
use std::time::{Duration, Instant};

use rmbt_server::config::Config;
use rmbt_server::config::constants::MAX_WRITE_SIZE;
use rmbt_server::events::ConnStats;
use rmbt_server::protocol::commands::run_commands;

use crate::support::client::{Client, session};

const ACCEPT: &str = "ACCEPT GETCHUNKS GETTIME PUT PUTNORESULT PING QUIT\n";

/// Run the command loop against a client that does what `talk` says and then disconnects.
fn run(over_websocket: bool, talk: impl FnOnce(&mut Client)) -> (io::Result<()>, ConnStats) {
    let (mut client, mut stream) = session(over_websocket);
    thread::scope(move |scope| {
        let served = scope.spawn(move || {
            let mut stats = ConnStats::default();
            let result = run_commands(&mut stream, 1, "some-uuid", &Config::default(), &mut stats);
            (result, stats)
        });
        talk(&mut client);
        drop(client);
        served.join().unwrap()
    })
}

/// Wait for the prompt and send `command`.
fn command(c: &mut Client, command: &str) {
    assert_eq!(c.line(), ACCEPT);
    c.send(command);
}

fn quit(c: &mut Client) {
    command(c, "QUIT");
    assert_eq!(c.line(), "BYE\n");
}

/// The nanoseconds in `TIME <ns>`.
fn time(line: &str) -> u64 {
    let ns = line
        .strip_prefix("TIME ")
        .and_then(|l| l.strip_suffix('\n'));
    ns.and_then(|ns| ns.parse().ok())
        .unwrap_or_else(|| panic!("not a TIME line: {line:?}"))
}

/// Time and bytes in `TIME <ns> BYTES <bytes>`, or `None` for the final `TIME <ns>`.
fn report(line: &str) -> Option<(u64, u64)> {
    let (ns, bytes) = line
        .trim_end()
        .strip_prefix("TIME ")
        .unwrap()
        .split_once(" BYTES ")?;
    Some((ns.parse().unwrap(), bytes.parse().unwrap()))
}

/// Receive chunks up to the last one and check their last bytes.
fn download(c: &mut Client, size: usize) -> Vec<Vec<u8>> {
    let mut chunks = Vec::new();
    loop {
        let chunk = c.chunk(size);
        let last = chunk[size - 1];
        chunks.push(chunk);
        match last {
            0x00 => {}
            0xFF => return chunks,
            other => panic!("chunk ends with {other:#x}"),
        }
    }
}

// ── Ping ────────────────────────────────────────────────────────────────────────

#[test]
fn ping() {
    for over_websocket in [false, true] {
        let (result, stats) = run(over_websocket, |c| {
            for _ in 0..2 {
                command(c, "PING");
                assert_eq!(c.line(), "PONG\n");
                thread::sleep(Duration::from_millis(5));
                c.send("OK");
                // The time from PONG to OK, so with the client's pause.
                assert!(time(&c.line()) >= 5_000_000);
            }
            quit(c);
        });
        assert!(result.is_ok());
        assert_eq!((stats.commands, stats.ping_count), (2, 2));
        assert!(stats.ping_min_ns >= 5_000_000 && stats.ping_max_ns >= stats.ping_min_ns);
    }
}

// ── Download ────────────────────────────────────────────────────────────────────

#[test]
fn getchunks_sends_that_many_chunks() {
    for over_websocket in [false, true] {
        let (result, stats) = run(over_websocket, |c| {
            for (args, count, size) in [
                ("1", 1, 4096),
                ("3", 3, 4096),
                ("2 10000", 2, 10_000),
                ("1 4194304", 1, 4_194_304),
            ] {
                command(c, &format!("GETCHUNKS {args}"));
                assert_eq!(download(c, size).len(), count, "{args}");
                c.send("OK");
                time(&c.line());
            }
            quit(c);
        });
        assert!(result.is_ok());
        assert_eq!(
            (stats.commands, stats.download_total),
            (4, 4 * 4096 + 20_000 + 4_194_304)
        );
    }
}

fn gettime(over_websocket: bool) {
    let (mut received, mut total) = (0, 0);
    let (result, stats) = run(over_websocket, |c| {
        let begin = Instant::now();
        command(c, "GETTIME 1 65536");
        while c.chunk(65_536)[65_535] == 0x00 {
            received += 65_536;
        }
        received += 65_536;
        assert!(
            begin.elapsed() >= Duration::from_secs(1),
            "{:?}",
            begin.elapsed()
        );
        c.send("OK");
        total = time(&c.line());
        quit(c);
    });
    assert!(result.is_ok());
    assert_eq!(stats.download_bytes, received);
    // Without the wait for the answer, which the client's time has.
    assert!((1_000_000_000..=total.into()).contains(&stats.download_ns));
}

#[test]
fn gettime_sends_for_that_long() {
    gettime(false);
}

#[test]
fn gettime_sends_for_that_long_over_websocket() {
    gettime(true);
}

#[test]
fn a_chunk_size_stays_for_the_next_commands() {
    let (result, _) = run(false, |c| {
        for (args, size) in [
            ("1", 4096),
            ("1 4194304", 4_194_304),
            ("1 4096", 4096),
            ("1 8192", 8192),
            ("1", 8192),
        ] {
            command(c, &format!("GETCHUNKS {args}"));
            download(c, size);
            c.send("OK");
            time(&c.line());
        }
        command(c, "PUTNORESULT");
        assert_eq!(c.line(), "OK\n");
        c.send_chunk(8192, 0xFF);
        time(&c.line());

        // As in the original: also from a command that is refused for its other argument.
        command(c, "GETCHUNKS 0 5000");
        assert_eq!(c.line(), "ERR\n");
        // One that is not allowed changes nothing.
        command(c, "GETCHUNKS 1 100");
        assert_eq!(c.line(), "ERR\n");
        command(c, "GETCHUNKS 1");
        download(c, 5000);
        c.send("OK");
        time(&c.line());
        quit(c);
    });
    assert!(result.is_ok());
}

/// Within 2 MiB, not even a small part of it comes twice, so there is nothing to compress.
#[test]
fn a_download_does_not_repeat_its_data() {
    for over_websocket in [false, true] {
        let (result, _) = run(over_websocket, |c| {
            for (count, size) in [(500, 4096), (40, 50_000), (2, 1_000_000)] {
                command(c, &format!("GETCHUNKS {count} {size}"));
                let mut seen = HashSet::new();
                for chunk in download(c, size) {
                    for part in chunk[..size - 1].as_chunks::<8>().0 {
                        assert!(seen.insert(*part), "{count} chunks of {size}");
                    }
                }
                c.send("OK");
                time(&c.line());
            }
            quit(c);
        });
        assert!(result.is_ok());
    }
}

/// Neither do two downloads start with the same.
#[test]
fn downloads_differ_from_each_other() {
    let (result, _) = run(false, |c| {
        let mut starts = HashSet::new();
        for _ in 0..10 {
            command(c, "GETCHUNKS 1");
            starts.insert(download(c, 4096).remove(0));
            c.send("OK");
            time(&c.line());
        }
        assert_eq!(starts.len(), 10);
        quit(c);
    });
    assert!(result.is_ok());
}

// ── Upload ──────────────────────────────────────────────────────────────────────

#[test]
fn put_reports_what_has_arrived() {
    for over_websocket in [false, true] {
        let mut before = 0;
        let (result, stats) = run(over_websocket, |c| {
            command(c, "PUT");
            assert_eq!(c.line(), "OK\n");
            for (n, last) in [(1, 0x00), (2, 0x00), (3, 0xFF)] {
                c.send_chunk(4096, last);
                let (ns, bytes) = report(&c.line()).unwrap();
                assert_eq!(bytes, n * 4096);
                assert!(ns > before);
                before = ns;
                thread::sleep(Duration::from_millis(3));
            }
            assert!(time(&c.line()) >= before);
            quit(c);
        });
        assert!(result.is_ok());
        assert_eq!((stats.commands, stats.upload_bytes), (1, 3 * 4096));
        assert_eq!(stats.upload_ns, before.into());
    }
}

#[test]
fn put_reports_at_most_once_per_millisecond() {
    let (result, stats) = run(false, |c| {
        command(c, "PUT");
        assert_eq!(c.line(), "OK\n");
        for n in 1..=300 {
            c.send_chunk(4096, if n == 300 { 0xFF } else { 0x00 });
        }
        let mut reports = Vec::new();
        while let Some(r) = report(&c.line()) {
            reports.push(r);
        }
        assert_eq!(reports[0].1, 4096);
        for pair in reports.windows(2) {
            assert!(pair[1].0 - pair[0].0 >= 1_000_000, "{pair:?}");
            assert!(pair[1].1 > pair[0].1, "{pair:?}");
        }
        quit(c);
    });
    assert!(result.is_ok());
    assert_eq!(stats.upload_bytes, 300 * 4096);
}

#[test]
fn putnoresult_reports_only_the_end() {
    for over_websocket in [false, true] {
        let (result, stats) = run(over_websocket, |c| {
            command(c, "PUTNORESULT 4194304");
            assert_eq!(c.line(), "OK\n");
            c.send_chunk(4_194_304, 0x00);
            c.send_chunk(4_194_304, 0xFF);
            time(&c.line());
            quit(c);
        });
        assert!(result.is_ok());
        assert_eq!((stats.commands, stats.upload_bytes), (1, 2 * 4_194_304));
    }
}

/// Where a chunk ends depends on the data alone, not on the messages it comes in.
#[test]
fn an_upload_may_come_in_pieces_of_any_size() {
    let mut data = vec![0x55; 10 * 4096];
    data[10 * 4096 - 1] = 0xFF;
    for over_websocket in [false, true] {
        for size in [1000, 4096, 5000, 3 * 4096, 10 * 4096] {
            let (result, stats) = run(over_websocket, |c| {
                command(c, "PUT");
                assert_eq!(c.line(), "OK\n");
                for piece in data.chunks(size) {
                    c.send_data(piece);
                }
                while report(&c.line()).is_some() {}
                quit(c);
            });
            assert!(result.is_ok(), "{size}");
            assert_eq!(stats.upload_bytes, 10 * 4096, "{size}");
        }
    }
}

/// As in the original: what a message has after the last chunk is ignored.
#[test]
fn an_upload_ends_with_the_last_chunk() {
    let mut data = vec![0x55; 5000];
    data[4095] = 0xFF;
    let (result, stats) = run(true, |c| {
        for _ in 0..2 {
            command(c, "PUTNORESULT");
            assert_eq!(c.line(), "OK\n");
            c.send_data(&data);
            time(&c.line());
        }
        quit(c);
    });
    assert!(result.is_ok());
    assert_eq!(stats.upload_total, 2 * 4096);
}

// ── Errors ──────────────────────────────────────────────────────────────────────

#[test]
fn invalid_arguments_get_err_and_the_session_goes_on() {
    let refused = [
        "GETCHUNKS",
        "GETCHUNKS 0",
        "GETCHUNKS 300001",
        "GETCHUNKS x",
        "GETCHUNKS 1 4095",
        "GETCHUNKS 1 4194305",
        "GETTIME",
        "GETTIME 0",
        "GETTIME 31",
        "GETTIME -1",
        "GETTIME 1 x",
        "PUT 100",
        "PUTNORESULT x",
    ];
    for over_websocket in [false, true] {
        let (result, stats) = run(over_websocket, |c| {
            for line in refused {
                command(c, line);
                assert_eq!(c.line(), "ERR\n", "{line}");
            }
            quit(c);
        });
        assert!(result.is_ok());
        assert_eq!(stats.commands as usize, refused.len());
        assert_eq!((stats.download_total, stats.upload_total), (0, 0));
    }
}

#[test]
fn unknown_commands_get_err_and_are_not_counted() {
    let (result, stats) = run(false, |c| {
        for line in ["HELLO", "ping", "", "TOKEN x"] {
            command(c, line);
            assert_eq!(c.line(), "ERR\n", "{line:?}");
        }
        quit(c);
    });
    assert!(result.is_ok());
    assert_eq!(stats.commands, 0);
}

#[test]
fn without_the_clients_ok_there_is_no_time() {
    let (result, stats) = run(false, |c| {
        command(c, "PING");
        assert_eq!(c.line(), "PONG\n");
        c.send("NO");
        assert_eq!(c.line(), "ERR\n");
        command(c, "GETCHUNKS 1");
        download(c, 4096);
        c.send("NO");
        assert_eq!(c.line(), "ERR\n");
        quit(c);
    });
    assert!(result.is_ok());
    // The download was sent and counts, the ping does not.
    assert_eq!(
        (stats.commands, stats.ping_count, stats.download_total),
        (2, 0, 4096)
    );
}

#[test]
fn a_client_that_disconnects_ends_the_loop() {
    let (result, _) = run(false, |c| assert_eq!(c.line(), ACCEPT));
    assert_eq!(result.unwrap_err().kind(), ErrorKind::UnexpectedEof);
}

// ── Test or pretest ─────────────────────────────────────────────────────────────

/// GETTIME is the test, GETCHUNKS the pretest. The time goes on until the client has everything and
/// says so.
#[test]
fn a_pretest_only_counts_for_the_total_of_the_downloads() {
    let (mut test, mut total) = ((0, 0), 0);
    let (result, stats) = run(false, |c| {
        for line in ["GETCHUNKS 3", "GETTIME 1", "GETTIME 1", "GETCHUNKS 1"] {
            command(c, line);
            let mut bytes = 4096;
            while c.chunk(4096)[4095] == 0x00 {
                bytes += 4096;
            }
            thread::sleep(Duration::from_millis(50));
            c.send("OK");
            let ns = u128::from(time(&c.line()));
            total += bytes;
            if line.starts_with("GETTIME") {
                test = (test.0 + bytes, test.1 + ns);
            }
        }
        quit(c);
    });
    assert!(result.is_ok());
    assert_eq!((stats.download_bytes, stats.download_ns), test);
    assert_eq!(stats.download_total, total);
}

/// PUT is the test, PUTNORESULT the pretest. If it is the only upload, it is the test: so do RTR's
/// clients for the command line.
#[test]
fn a_pretest_only_counts_for_the_total_of_the_uploads() {
    // The first upload has one chunk, the second two, the third four.
    for (commands, chunks) in [
        (&["PUTNORESULT"][..], 1),
        (&["PUTNORESULT", "PUTNORESULT", "PUTNORESULT"], 0),
        (&["PUTNORESULT", "PUTNORESULT", "PUT"], 4),
        (&["PUTNORESULT", "PUT", "PUTNORESULT"], 2),
        (&["PUT", "PUTNORESULT"], 1),
        (&["PUT", "PUT"], 3),
    ] {
        let mut total = 0;
        let (result, stats) = run(false, |c| {
            for (n, line) in commands.iter().enumerate() {
                command(c, line);
                assert_eq!(c.line(), "OK\n");
                for left in (0..1 << n).rev() {
                    c.send_chunk(4096, if left == 0 { 0xFF } else { 0x00 });
                    total += 4096;
                }
                while report(&c.line()).is_some() {}
            }
            quit(c);
        });
        assert!(result.is_ok());
        assert_eq!(stats.upload_bytes, chunks * 4096, "{commands:?}");
        assert_eq!(stats.upload_total, total, "{commands:?}");
        assert_eq!(stats.upload_ns == 0, chunks == 0, "{commands:?}");
    }
}

// ── Tests that the client breaks off ────────────────────────────────────────────

/// How long a client does nothing before it leaves. The time of an upload must not include it. That
/// of a download does, as the client may still be receiving.
const SILENCE: Duration = Duration::from_secs(1);

#[test]
fn a_download_counts_if_the_client_leaves() {
    for over_websocket in [false, true] {
        let (result, stats) = run(over_websocket, |c| {
            // A short one first, as clients do it. It is complete.
            command(c, "GETCHUNKS 1");
            download(c, 4096);
            c.send("OK");
            time(&c.line());

            command(c, "GETTIME 30");
            for _ in 0..1000 {
                c.chunk(4096);
            }
            thread::sleep(SILENCE);
        });
        assert!(result.is_err());
        assert_eq!(stats.commands, 2);
        // The last write does not count if the client leaves during it.
        let counted = stats.download_bytes + MAX_WRITE_SIZE as u64;
        assert!(counted >= 1000 * 4096, "{stats:?}");
        assert_eq!(stats.download_total, stats.download_bytes + 4096);
        assert!(stats.download_ns > 0);
    }
}

/// The system takes some MB from the server at once, and most of it never gets to this client.
#[cfg(target_os = "linux")]
#[test]
fn what_the_client_did_not_get_does_not_count() {
    let (result, stats) = run(false, |c| {
        command(c, "GETTIME 30");
        thread::sleep(SILENCE);
    });
    assert!(result.is_err());
    // It reads nothing, so it has what fits into its own buffer.
    assert!((1..1_000_000).contains(&stats.download_bytes), "{stats:?}");
    assert_eq!(stats.download_total, stats.download_bytes);
    assert!(stats.download_ns >= (SILENCE / 2).as_nanos(), "{stats:?}");
}

/// The system may take one more write long after the client has stopped reading. So the client
/// stays until the server gives up: only then it is certain that the last write failed, and how
/// long it waited.
#[test]
fn the_time_of_a_download_ends_with_the_last_successful_write() {
    for over_websocket in [false, true] {
        let (mut client, mut stream) = session(over_websocket);
        let socket = stream.tcp().socket();
        socket.set_write_timeout(Some(SILENCE)).unwrap();
        let (stats, total) = thread::scope(|scope| {
            let served = scope.spawn(|| {
                let mut stats = ConnStats::default();
                let start = Instant::now();
                run_commands(&mut stream, 1, "some-uuid", &Config::default(), &mut stats)
                    .unwrap_err();
                (stats, start.elapsed())
            });
            command(&mut client, "GETTIME 30");
            for _ in 0..100 {
                client.chunk(4096);
            }
            served.join().unwrap()
        });
        assert!(stats.download_ns > 0);
        // Half of it, as the limits of the system are not exact.
        let waited = (SILENCE / 2).as_nanos();
        assert!(
            stats.download_ns + waited < total.as_nanos(),
            "{total:?} {stats:?}"
        );
    }
}

#[test]
fn a_download_counts_without_an_answer() {
    let (result, stats) = run(false, |c| {
        command(c, "GETCHUNKS 2");
        download(c, 4096);
    });
    assert_eq!(result.unwrap_err().kind(), ErrorKind::UnexpectedEof);
    assert_eq!(stats.download_total, 2 * 4096);
}

#[test]
fn an_upload_counts_if_the_client_leaves() {
    for over_websocket in [false, true] {
        let (result, stats) = run(over_websocket, |c| {
            // A complete one first.
            command(c, "PUTNORESULT");
            assert_eq!(c.line(), "OK\n");
            c.send_chunk(4096, 0xFF);
            time(&c.line());

            command(c, "PUT");
            assert_eq!(c.line(), "OK\n");
            for _ in 0..3 {
                c.send_chunk(4096, 0x00);
            }
            thread::sleep(SILENCE);
            c.send_chunk(100, 0x00); // a part of a chunk does not count
        });
        assert!(result.is_err());
        assert_eq!((stats.commands, stats.upload_bytes), (2, 3 * 4096));
        assert_eq!(stats.upload_total, 4 * 4096);
        let time = stats.upload_ns;
        assert!(time > 0 && time < SILENCE.as_nanos(), "{stats:?}");
    }
}
