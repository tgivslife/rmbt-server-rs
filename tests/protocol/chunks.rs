use std::time::Duration;

use rmbt_server::config::constants::MAX_WRITE_SIZE;
use rmbt_server::protocol::chunks::{ChunkSender, chunks_per_write};

use crate::support::client::session;

const SECOND: Duration = Duration::from_secs(1);

#[test]
fn a_download_starts_with_a_single_chunk() {
    for size in [4096, 65_536, 4_194_304] {
        assert_eq!(chunks_per_write(size, 0, Duration::ZERO), 1);
        assert_eq!(chunks_per_write(size, 0, SECOND), 1);
    }
}

#[test]
fn a_write_takes_no_longer_than_5_ms() {
    // 1, 10, 20 and 100 Mbit/s, that is up to 62,500 bytes in 5 ms.
    for (bytes, chunks) in [
        (125_000, 1),
        (1_250_000, 1),
        (2_500_000, 3),
        (12_500_000, 15),
    ] {
        assert_eq!(chunks_per_write(4096, bytes, SECOND), chunks);
        assert_eq!(chunks_per_write(4096, bytes * 7, SECOND * 7), chunks);
    }
}

#[test]
fn a_write_stays_below_the_limit() {
    // 80 Gbit/s, and more than can be.
    let fast = [(10_000_000_000, SECOND), (u64::MAX, Duration::ZERO)];
    for (size, chunks) in [
        (4096, 16),
        // With the head of a WebSocket message.
        (4100, 15),
        (30_000, 2),
        (40_000, 1),
        (65_536, 1),
        (4_194_304, 1),
    ] {
        for (bytes, elapsed) in fast {
            assert_eq!(chunks_per_write(size, bytes, elapsed), chunks);
        }
        assert!(chunks == 1 || chunks * size <= MAX_WRITE_SIZE);
    }
}

#[test]
fn only_the_last_chunk_of_the_last_write_ends_the_download() {
    for over_websocket in [false, true] {
        for size in [4096, 40_000] {
            let (mut client, mut stream) = session(over_websocket);
            let mut chunks = ChunkSender::new(&mut stream, size).unwrap();
            let mut last_bytes = Vec::new();
            for (count, end) in [(1, false), (3, false), (2, true), (1, true)] {
                chunks.send(count, end).unwrap();
                for _ in 0..count {
                    last_bytes.push(client.chunk(size)[size - 1]);
                }
            }
            assert_eq!(last_bytes, [0, 0, 0, 0, 0, 0xFF, 0xFF], "{size}");
        }
    }
}
