// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

//! The chunks of a download.

use std::io::{self, IoSlice};
use std::sync::LazyLock;
use std::time::Duration;

use crate::config::constants::{MAX_CHUNK_SIZE, MAX_WRITE_SIZE};
use crate::stream::Stream;

/// What downloads consist of. They go through it again and again, so the same data comes back
/// after 2 MiB at the earliest. That is too far back for compression on the way to notice. More
/// data would be slower, as it does not stay in the processor's cache.
static RANDOM: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut data = vec![0; MAX_CHUNK_SIZE as usize];
    fastrand::fill(&mut data);
    data
});

/// Create the random data now, instead of during the first download.
pub fn prepare() {
    LazyLock::force(&RANDOM);
}

/// How many chunks to send in one write, after `sent` bytes in `elapsed`. With what comes
/// before it, a chunk has `size` bytes. It is no more than the line has taken in 5 ms so far:
/// a slow line needs half a second for the largest write, and a download has to end on time.
pub fn chunks_per_write(size: usize, sent: u64, elapsed: Duration) -> usize {
    let in_5_ms = u128::from(sent) * 5_000_000 / elapsed.as_nanos().max(1);
    let bytes = usize::try_from(in_5_ms).map_or(MAX_WRITE_SIZE, |n| n.min(MAX_WRITE_SIZE));
    (bytes / size).max(1)
}

/// Sends the chunks of one download. Everything that takes time is done in `new`.
pub struct ChunkSender<'a> {
    stream: &'a mut Stream,
    /// What comes before each chunk.
    head: Vec<u8>,
    /// Size of a chunk, with its last byte, which tells whether more follow.
    size: usize,
    /// Where in the random data the next chunk starts.
    position: usize,
}

impl<'a> ChunkSender<'a> {
    pub fn new(stream: &'a mut Stream, size: usize) -> io::Result<Self> {
        let head = stream.start_chunks(size)?;
        Ok(Self {
            stream,
            head,
            size,
            // Connections that run at the same time do not send the same.
            position: fastrand::usize(..=RANDOM.len() - size),
        })
    }

    /// The bytes that a chunk takes, with what comes before it.
    pub fn size_with_head(&self) -> usize {
        self.head.len() + self.size
    }

    /// Send `count` chunks, the last of which ends the download if `end` is set. The random data
    /// is sent from where it is: collecting the chunks in a buffer first is not faster.
    pub fn send(&mut self, count: usize, end: bool) -> io::Result<()> {
        let mut parts = Vec::with_capacity(3 * count);
        for left in (0..count).rev() {
            if self.position + self.size > RANDOM.len() {
                self.position = 0;
            }
            let data = &RANDOM[self.position..self.position + self.size - 1];
            self.position += self.size;
            let last_byte: &[u8] = if end && left == 0 { &[0xFF] } else { &[0x00] };
            parts.extend([&self.head, data, last_byte].map(IoSlice::new));
        }
        self.stream.write_chunks(&mut parts)
    }
}
