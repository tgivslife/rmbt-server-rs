// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use log::{debug, info};
use std::io;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::config::constants::{
    CHUNK_SIZE, MAX_CHUNK_SIZE, MAX_CHUNKS, MAX_SECONDS, MIN_CHUNK_SIZE,
};
use crate::events::{ConnStats, Purpose};
use crate::logger::cut_long_words;
use crate::protocol::chunks::{ChunkSender, chunks_per_write};
use crate::stream::Stream;

const ACCEPT_LINE: &str = "ACCEPT GETCHUNKS GETTIME PUT PUTNORESULT PING QUIT\n";

/// Main command dispatch loop — runs after the greeting/auth phase succeeds.
///
/// Mirrors the infinite `for(;;)` loop in the C reference's `handle_connection()`.
/// Each iteration sends the ACCEPT line and waits for one command. All of them together may take
/// up to `measurement_limit`, and each upload up to `upload_limit`.
pub fn run_commands(
    stream: &mut Stream,
    conn_id: usize,
    uuid: &str,
    config: &Config,
    stats: &mut ConnStats,
) -> io::Result<()> {
    // The current chunk size negotiated with this client.
    let mut chunk_size: usize = CHUNK_SIZE;
    let mut unknown_logged = false;

    let end = Instant::now() + config.measurement_limit;
    let time_left = || end.saturating_duration_since(Instant::now());
    stream.tcp().set_time_limit(Some(time_left()));

    loop {
        stream.write_line(ACCEPT_LINE)?;

        let line = stream.read_line()?;
        let line = line.trim();

        debug!("[conn {conn_id}] command: {:?}", cut_long_words(line));

        // Split into at most 3 fields: command, arg1, arg2
        let mut parts = line.splitn(3, ' ');
        let cmd = parts.next().unwrap_or("");
        let arg1 = parts.next().unwrap_or("").trim();
        let arg2 = parts.next().unwrap_or("").trim();

        match cmd {
            "GETTIME" => {
                stats.commands += 1;
                handle_gettime(stream, arg1, arg2, &mut chunk_size, stats)?;
            }
            "GETCHUNKS" => {
                stats.commands += 1;
                handle_getchunks(stream, arg1, arg2, &mut chunk_size, stats)?;
            }
            "PUT" | "PUTNORESULT" => {
                stats.commands += 1;
                let limit = config.upload_limit.min(time_left());
                stream.tcp().set_time_limit(Some(limit));
                handle_put(stream, arg1, &mut chunk_size, cmd == "PUT", stats)?;
                stream.tcp().set_time_limit(Some(time_left()));
            }
            "PING" => {
                stats.commands += 1;
                handle_ping(stream, stats)?;
            }
            "QUIT" => {
                stream.write_line("BYE\n")?;
                info!("[conn {conn_id}] QUIT received; uuid={uuid}");
                return Ok(());
            }
            other => {
                // Only once, as a client could fill the disk otherwise. The debug log has them all.
                if !unknown_logged {
                    let shown = cut_long_words(other);
                    info!("[conn {conn_id}] unknown command: {shown:?}");
                    unknown_logged = true;
                }
                stream.write_line("ERR\n")?;
            }
        }
    }
}

// ─── GETTIME ─────────────────────────────────────────────────────────────────

/// `GETTIME <seconds> [chunksize]`
///
/// Send random chunks continuously until `seconds` have elapsed on the server.
/// Mark the final chunk with termination byte 0xFF.
/// Wait for client's "OK", then send `TIME <nanoseconds>`.
fn handle_gettime(
    stream: &mut Stream,
    arg_secs: &str,
    arg_chunk: &str,
    chunk_size: &mut usize,
    stats: &mut ConnStats,
) -> io::Result<()> {
    if !set_chunk_size(chunk_size, arg_chunk) {
        return stream.write_line("ERR\n");
    }

    let seconds: u32 = match arg_secs.parse() {
        Ok(s) if s > 0 && s <= MAX_SECONDS => s,
        _ => {
            stream.write_line("ERR\n")?;
            return Ok(());
        }
    };

    let time = Duration::from_secs(u64::from(seconds));
    download(stream, *chunk_size, Length::Time(time), stats)
}

// ─── GETCHUNKS ───────────────────────────────────────────────────────────────

/// `GETCHUNKS <count> [chunksize]`
///
/// Send exactly `count` chunks.  Last chunk is marked with 0xFF.
/// Wait for "OK", reply with `TIME <ns>`.
fn handle_getchunks(
    stream: &mut Stream,
    arg_count: &str,
    arg_chunk: &str,
    chunk_size: &mut usize,
    stats: &mut ConnStats,
) -> io::Result<()> {
    if !set_chunk_size(chunk_size, arg_chunk) {
        return stream.write_line("ERR\n");
    }

    let count: u32 = match arg_count.parse() {
        Ok(n) if n > 0 && n <= MAX_CHUNKS => n,
        _ => {
            stream.write_line("ERR\n")?;
            return Ok(());
        }
    };

    download(stream, *chunk_size, Length::Chunks(count as usize), stats)
}

/// When a download is over.
#[derive(Clone, Copy)]
enum Length {
    Time(Duration),
    Chunks(usize),
}

/// Send random chunks of `size` bytes. The last one is marked with the termination byte 0xFF.
/// Wait for the client's "OK", then send `TIME <nanoseconds>`.
///
/// Many clients leave before the end: RTR's apps do so as soon as their time is over. The
/// statistics then have what they got until that moment.
fn download(
    stream: &mut Stream,
    size: usize,
    length: Length,
    stats: &mut ConnStats,
) -> io::Result<()> {
    let chunks = ChunkSender::new(stream, size)?;
    let start = Instant::now();
    let (bytes_sent, elapsed, result) = send_chunks(chunks, size, length, start);
    // Only with its answer the client has everything. On a slow line much is still waiting in the
    // system before.
    let answer = result.and_then(|()| stream.read_line());
    let total = start.elapsed();

    let (bytes, time) = if answer.is_ok() {
        (bytes_sent, total)
    } else {
        let tcp = stream.tcp();
        // If the client was silent for too long, that is not part of the download.
        let time = tcp.end_reason().map_or(total, |_| elapsed);
        (bytes_sent.saturating_sub(tcp.unconfirmed()), time)
    };
    let purpose = match length {
        Length::Time(_) => Purpose::Test,
        Length::Chunks(_) => Purpose::Pretest,
    };
    stats.add_download(purpose, bytes, time.as_nanos());

    if answer?.trim() != "OK" {
        stream.write_line("ERR\n")?;
        return Ok(());
    }
    stream.write_line(&format!("TIME {}\n", total.as_nanos()))
}

/// Returns the bytes sent and the time up to the end of the last write, also if one fails.
fn send_chunks(
    mut chunks: ChunkSender,
    size: usize,
    length: Length,
    start: Instant,
) -> (u64, Duration, io::Result<()>) {
    let mut elapsed = Duration::ZERO;
    let mut sent = 0;
    let mut bytes_sent = 0u64;
    loop {
        let left = match length {
            Length::Time(time) if elapsed >= time => 1,
            Length::Time(_) => usize::MAX,
            Length::Chunks(count) => count - sent,
        };
        let count = chunks_per_write(chunks.size_with_head(), bytes_sent, elapsed).min(left);
        let result = chunks.send(count, count == left);
        if result.is_err() {
            return (bytes_sent, elapsed, result);
        }
        elapsed = start.elapsed();
        sent += count;
        bytes_sent += count as u64 * size as u64;
        if count == left {
            return (bytes_sent, elapsed, Ok(()));
        }
    }
}

// ─── PUT / PUTNORESULT ───────────────────────────────────────────────────────

/// `PUT [chunksize]` / `PUTNORESULT [chunksize]`
///
/// Receive upload data from client until the chunk with last-byte 0xFF.
/// For PUT: send `TIME <t> BYTES <b>` after each chunk, but at most every 1 ms.
/// For PUTNORESULT: no intermediate feedback.
/// Both: send final `TIME <ns>` after receiving the terminal chunk.
///
/// The statistics grow with each chunk, as a client may leave before the end.
fn handle_put(
    stream: &mut Stream,
    arg_chunk: &str,
    chunk_size: &mut usize,
    send_intermediate: bool,
    stats: &mut ConnStats,
) -> io::Result<()> {
    if !set_chunk_size(chunk_size, arg_chunk) {
        return stream.write_line("ERR\n");
    }

    stream.write_line("OK\n")?;
    let purpose = stats.start_upload(send_intermediate);

    let start = Instant::now();
    // Up to the end of the last chunk.
    let mut elapsed = Duration::ZERO;
    let mut total_bytes = 0u64;
    let mut last_report_ns: Option<u128> = None;

    loop {
        let last_byte = stream.read_chunk(*chunk_size)?;
        let now = start.elapsed();
        let ns = now.saturating_sub(elapsed).as_nanos();
        stats.add_upload(purpose, *chunk_size as u64, ns);
        elapsed = now;
        total_bytes += *chunk_size as u64;

        if send_intermediate {
            let elapsed_ns = elapsed.as_nanos();
            if last_report_ns.is_none_or(|last| elapsed_ns - last >= 1_000_000) {
                last_report_ns = Some(elapsed_ns);
                let line = format!("TIME {elapsed_ns} BYTES {total_bytes}\n");
                stream.write_line(&line)?;
            }
        }

        if last_byte == 0xFF {
            break;
        }
    }
    stream.end_upload()?;

    let total_ns = start.elapsed().as_nanos();
    stream.write_line(&format!("TIME {total_ns}\n"))?;
    Ok(())
}

// ─── PING ────────────────────────────────────────────────────────────────────

/// `PING`
///
/// Immediately reply `PONG`, wait for "OK", then send `TIME <ns>`.
/// The measured time is from PONG-sent to OK-received, matching the C code.
fn handle_ping(stream: &mut Stream, stats: &mut ConnStats) -> io::Result<()> {
    let start = Instant::now();

    stream.write_line("PONG\n")?;

    let ack = stream.read_line()?;
    if ack.trim() != "OK" {
        stream.write_line("ERR\n")?;
        return Ok(());
    }

    let ns = start.elapsed().as_nanos();
    stats.add_ping(ns);
    stream.write_line(&format!("TIME {ns}\n"))?;
    Ok(())
}

// ─── helpers ─────────────────────────────────────────────────────────────────

/// Take over the chunk size of a command, which may also have none. False if it is not allowed.
fn set_chunk_size(chunk_size: &mut usize, arg: &str) -> bool {
    if arg.is_empty() {
        return true;
    }
    match arg.parse() {
        Ok(size) if (MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&size) => {
            *chunk_size = size as usize;
            true
        }
        _ => false,
    }
}
