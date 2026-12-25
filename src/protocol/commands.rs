// Based on open-rmbt-server v1.10.1 by RTR-NetTest (Apache-2.0), modified. See NOTICE.

use log::{debug, error, info};
use std::io;
use std::time::{Duration, Instant};

use crate::config::constants::{
    CHUNK_SIZE, MAX_CHUNK_SIZE, MAX_CHUNKS, MAX_SECONDS, MIN_CHUNK_SIZE,
};
use crate::events::ConnStats;
use crate::protocol::chunks::{ChunkSender, chunks_per_write};
use crate::stream::Stream;

const ACCEPT_LINE: &str = "ACCEPT GETCHUNKS GETTIME PUT PUTNORESULT PING QUIT\n";

/// Main command dispatch loop — runs after the greeting/auth phase succeeds.
///
/// Mirrors the infinite `for(;;)` loop in the C reference's `handle_connection()`.
/// Each iteration sends the ACCEPT line and waits for one command. An upload may take up to
/// `upload_limit`.
pub fn run_commands(
    stream: &mut Stream,
    conn_id: usize,
    uuid: &str,
    upload_limit: Duration,
    stats: &mut ConnStats,
) -> io::Result<()> {
    // The current chunk size negotiated with this client.
    let mut chunk_size: usize = CHUNK_SIZE;
    let max_chunk_size = MAX_CHUNK_SIZE as usize;

    loop {
        stream.write_line(ACCEPT_LINE)?;

        let line = stream.read_line()?;
        let line = line.trim();

        debug!("[conn {conn_id}] command: {line:?}");

        // Split into at most 3 fields: command, arg1, arg2
        let mut parts = line.splitn(3, ' ');
        let cmd = parts.next().unwrap_or("");
        let arg1 = parts.next().unwrap_or("").trim();
        let arg2 = parts.next().unwrap_or("").trim();

        match cmd {
            "GETTIME" => {
                stats.commands += 1;
                handle_gettime(
                    stream,
                    conn_id,
                    arg1,
                    arg2,
                    &mut chunk_size,
                    max_chunk_size,
                    stats,
                )?;
            }
            "GETCHUNKS" => {
                stats.commands += 1;
                handle_getchunks(
                    stream,
                    conn_id,
                    arg1,
                    arg2,
                    &mut chunk_size,
                    max_chunk_size,
                    stats,
                )?;
            }
            "PUT" => {
                stats.commands += 1;
                stream.tcp().set_time_limit(Some(upload_limit));
                handle_put(
                    stream,
                    conn_id,
                    arg1,
                    &mut chunk_size,
                    max_chunk_size,
                    true,
                    stats,
                )?;
                stream.tcp().set_time_limit(None);
            }
            "PUTNORESULT" => {
                stats.commands += 1;
                stream.tcp().set_time_limit(Some(upload_limit));
                handle_put(
                    stream,
                    conn_id,
                    arg1,
                    &mut chunk_size,
                    max_chunk_size,
                    false,
                    stats,
                )?;
                stream.tcp().set_time_limit(None);
            }
            "PING" => {
                stats.commands += 1;
                handle_ping(stream, conn_id, stats)?;
            }
            "QUIT" => {
                stream.write_line("BYE\n")?;
                info!("[conn {conn_id}] QUIT received; uuid={uuid}");
                return Ok(());
            }
            other => {
                error!("[conn {conn_id}] unknown command: {other:?}");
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
    _conn_id: usize,
    arg_secs: &str,
    arg_chunk: &str,
    chunk_size: &mut usize,
    max_chunk_size: usize,
    stats: &mut ConnStats,
) -> io::Result<()> {
    // Optional chunk-size override
    if !arg_chunk.is_empty() {
        if let Some(cs) = parse_chunk_size(arg_chunk, max_chunk_size) {
            *chunk_size = cs;
        } else {
            stream.write_line("ERR\n")?;
            return Ok(());
        }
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
    _conn_id: usize,
    arg_count: &str,
    arg_chunk: &str,
    chunk_size: &mut usize,
    max_chunk_size: usize,
    stats: &mut ConnStats,
) -> io::Result<()> {
    if !arg_chunk.is_empty() {
        if let Some(cs) = parse_chunk_size(arg_chunk, max_chunk_size) {
            *chunk_size = cs;
        } else {
            stream.write_line("ERR\n")?;
            return Ok(());
        }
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
fn download(
    stream: &mut Stream,
    size: usize,
    length: Length,
    stats: &mut ConnStats,
) -> io::Result<()> {
    let mut chunks = ChunkSender::new(stream, size)?;
    let start = Instant::now();
    let mut sent = 0;
    let mut bytes_sent = 0u64;
    loop {
        let elapsed = start.elapsed();
        let left = match length {
            Length::Time(time) if elapsed >= time => 1,
            Length::Time(_) => usize::MAX,
            Length::Chunks(count) => count - sent,
        };
        let count = chunks_per_write(chunks.size_with_head(), bytes_sent, elapsed).min(left);
        chunks.send(count, count == left)?;
        sent += count;
        bytes_sent += count as u64 * size as u64;
        if count == left {
            break;
        }
    }
    // Record server-side download throughput (send duration, before the client ACK).
    stats.add_download(bytes_sent, start.elapsed().as_nanos());

    // Wait for client acknowledgement.
    let ack = stream.read_line()?;
    if ack.trim() != "OK" {
        stream.write_line("ERR\n")?;
        return Ok(());
    }

    // Report the total elapsed time.
    let total_ns = start.elapsed().as_nanos();
    stream.write_line(&format!("TIME {total_ns}\n"))
}

// ─── PUT / PUTNORESULT ───────────────────────────────────────────────────────

/// `PUT [chunksize]` / `PUTNORESULT [chunksize]`
///
/// Receive upload data from client until the chunk with last-byte 0xFF.
/// For PUT: send `TIME <t> BYTES <b>` after each chunk, but at most every 1 ms.
/// For PUTNORESULT: no intermediate feedback.
/// Both: send final `TIME <ns>` after receiving the terminal chunk.
fn handle_put(
    stream: &mut Stream,
    _conn_id: usize,
    arg_chunk: &str,
    chunk_size: &mut usize,
    max_chunk_size: usize,
    send_intermediate: bool,
    stats: &mut ConnStats,
) -> io::Result<()> {
    if !arg_chunk.is_empty() {
        if let Some(cs) = parse_chunk_size(arg_chunk, max_chunk_size) {
            *chunk_size = cs;
        } else {
            stream.write_line("ERR\n")?;
            return Ok(());
        }
    }

    stream.write_line("OK\n")?;

    let start = Instant::now();
    let mut total_bytes = 0u64;
    let mut buf = vec![0u8; *chunk_size];
    let mut last_report_ns: Option<u128> = None;

    loop {
        stream.read_exact(&mut buf)?;
        total_bytes += *chunk_size as u64;
        let last_byte = buf[*chunk_size - 1];

        if send_intermediate {
            let elapsed_ns = start.elapsed().as_nanos();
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

    let total_ns = start.elapsed().as_nanos();
    stats.add_upload(total_bytes, total_ns);
    stream.write_line(&format!("TIME {total_ns}\n"))?;
    Ok(())
}

// ─── PING ────────────────────────────────────────────────────────────────────

/// `PING`
///
/// Immediately reply `PONG`, wait for "OK", then send `TIME <ns>`.
/// The measured time is from PONG-sent to OK-received, matching the C code.
fn handle_ping(stream: &mut Stream, _conn_id: usize, stats: &mut ConnStats) -> io::Result<()> {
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

/// Parse and validate a chunk size argument.
/// Returns `None` if the value is out of range or not a valid number.
fn parse_chunk_size(s: &str, max: usize) -> Option<usize> {
    let n: usize = s.parse().ok()?;
    if n < MIN_CHUNK_SIZE as usize || n > max {
        return None;
    }
    Some(n)
}
