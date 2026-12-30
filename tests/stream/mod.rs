mod tcp;
mod transport;

use std::io::{self, ErrorKind, IoSlice, Read, Write};
use std::time::Duration;
use std::{iter, thread};

use rmbt_server::config::constants::{MAX_HEAD_SIZE, MAX_LINE_LENGTH};
use rmbt_server::stream::Stream;
use tungstenite::protocol::frame::coding::CloseCode;
use tungstenite::{Error, Message};

use crate::support::net::{raw, websocket};

#[test]
fn a_stream_knows_its_kind_and_peer() {
    let (client, s) = raw();
    assert_eq!(
        (s.kind_name(), s.peer_addr()),
        ("raw", Some(client.local_addr().unwrap()))
    );
    let (client, s) = websocket();
    assert_eq!(
        (s.kind_name(), s.peer_addr()),
        ("websocket", Some(client.get_ref().local_addr().unwrap()))
    );
}

// ── Raw ─────────────────────────────────────────────────────────────────────────

#[test]
fn raw_lines_lose_their_line_end() {
    let (mut client, mut s) = raw();
    client.write_all(b"PING\nGETTIME 7\r\n\n").unwrap();
    assert_eq!(s.read_line().unwrap(), "PING");
    assert_eq!(s.read_line().unwrap(), "GETTIME 7");
    assert_eq!(s.read_line().unwrap(), "");
}

#[test]
fn raw_line_length_is_limited() {
    // The limit includes the newline.
    let line = "x".repeat(MAX_LINE_LENGTH - 1);
    let (mut client, mut s) = raw();
    client.write_all(format!("{line}\n").as_bytes()).unwrap();
    assert_eq!(s.read_line().unwrap(), line);

    // Refused as soon as it is too long, without waiting for a newline.
    client
        .write_all("x".repeat(MAX_LINE_LENGTH + 1).as_bytes())
        .unwrap();
    assert_eq!(s.read_line().unwrap_err().kind(), ErrorKind::InvalidData);
}

#[test]
fn raw_line_errors() {
    let (mut client, mut s) = raw();
    client.write_all(b"\xff\xfe\n").unwrap();
    assert_eq!(s.read_line().unwrap_err().kind(), ErrorKind::InvalidData);
    drop(client);
    assert_eq!(s.read_line().unwrap_err().kind(), ErrorKind::UnexpectedEof);
}

#[test]
fn raw_data_after_a_line_is_kept() {
    let (mut client, mut s) = raw();
    client.write_all(b"PUT\n12").unwrap();
    assert_eq!(s.read_line().unwrap(), "PUT");
    client.write_all(b"345678").unwrap();
    let mut buf = [0u8; 8];
    s.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"12345678");
}

#[test]
fn raw_writes_bytes_as_they_are() {
    let (mut client, mut s) = raw();
    s.write_line("OK\n").unwrap();
    assert_eq!(s.start_chunks(2).unwrap(), b"");
    let mut parts = [&[][..], &[0x00], &[], &[0xFF]].map(IoSlice::new);
    s.write_chunks(&mut parts).unwrap();
    drop(s);
    let mut got = Vec::new();
    client.read_to_end(&mut got).unwrap();
    assert_eq!(got, b"OK\n\x00\xFF");
}

// ── WebSocket ───────────────────────────────────────────────────────────────────

#[test]
fn websocket_lines_are_text_and_chunks_binary() {
    let (mut client, mut s) = websocket();
    for size in [4096, 65_535, 65_536, 4_194_304] {
        s.write_line("OK\n").unwrap();
        assert_eq!(client.read().unwrap(), Message::text("OK\n"));

        let head = s.start_chunks(size).unwrap();
        assert!(head.len() <= MAX_HEAD_SIZE, "{}", head.len());
        let chunk = vec![b'a'; size];
        thread::scope(|scope| {
            // Two chunks in one write are still two messages.
            scope.spawn(|| {
                let mut parts = [&head, &chunk, &head, &chunk].map(|p| IoSlice::new(p));
                s.write_chunks(&mut parts).unwrap();
            });
            for _ in 0..2 {
                let same = client.read().unwrap() == Message::binary(chunk.clone());
                assert!(same, "{size}");
            }
        });
    }
}

#[test]
fn websocket_lines_come_as_text_or_binary() {
    let (mut client, mut s) = websocket();
    for msg in [
        Message::text("PING\n"),
        Message::text("PING\r\n"),
        Message::text("PING"),
        Message::binary(&b"PING\r\n"[..]),
    ] {
        // A WebSocket ping in between is not a line.
        client.send(Message::Ping(Vec::new().into())).unwrap();
        client.send(msg).unwrap();
        assert_eq!(s.read_line().unwrap(), "PING");
    }
}

#[test]
fn websocket_chunks_are_joined_from_frames() {
    let (mut client, mut s) = websocket();
    client.send(Message::binary(vec![1u8; 3])).unwrap();
    client.send(Message::text("ab")).unwrap();
    client.send(Message::binary(vec![2u8; 3])).unwrap();
    let mut buf = [0u8; 8];
    s.read_exact(&mut buf).unwrap();
    assert_eq!(buf, [1, 1, 1, b'a', b'b', 2, 2, 2]);
}

#[test]
fn websocket_data_beyond_the_chunk_belongs_to_the_next() {
    let (mut client, mut s) = websocket();
    let mut buf = [0u8; 4];
    client.send(Message::binary(&b"1234567890"[..])).unwrap();
    client.send(Message::text("abcdef")).unwrap();
    for chunk in [b"1234", b"5678", b"90ab", b"cdef"] {
        s.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, chunk);
    }

    // But not to a line, which is always a message of its own, nor to what follows it.
    client.send(Message::binary(&b"12345"[..])).unwrap();
    client.send(Message::text("PING\n")).unwrap();
    client.send(Message::binary(&b"next"[..])).unwrap();
    s.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"1234");
    assert_eq!(s.read_line().unwrap(), "PING");
    s.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"next");
}

#[test]
fn websocket_close_ends_the_stream() {
    let (mut client, mut s) = websocket();
    client.close(None).unwrap();
    assert_eq!(
        s.read_line().unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );

    let (mut client, mut s) = websocket();
    client.close(None).unwrap();
    assert_eq!(
        s.read_exact(&mut [0u8; 4]).unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
}

/// Many clients just leave, without the closing message.
#[test]
fn a_lost_websocket_connection_is_reported_as_such() {
    let reads: [fn(&mut Stream) -> io::Result<()>; 2] =
        [|s| s.read_line().map(drop), |s| s.read_exact(&mut [0; 4])];
    for read in reads {
        let (client, mut s) = websocket();
        drop(client);
        assert_eq!(read(&mut s).unwrap_err().kind(), ErrorKind::ConnectionReset);
    }

    let (client, mut s) = websocket();
    drop(client);
    let error = iter::repeat_with(|| s.write_chunks(&mut [IoSlice::new(&[0; 4096])]))
        .find_map(Result::err)
        .unwrap();
    // Which one depends on the system.
    assert!(
        matches!(
            error.kind(),
            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe
        ),
        "{error:?}"
    );
}

// ── Goodbye ─────────────────────────────────────────────────────────────────────

#[test]
fn a_websocket_ends_with_a_closing_message() {
    let (mut client, mut s) = websocket();
    let closing = thread::spawn(move || s.close(true));
    let Message::Close(Some(goodbye)) = client.read().unwrap() else {
        panic!("not a closing message");
    };
    assert_eq!(goodbye.code, CloseCode::Normal);
    // The client's answer goes out with the next call. The server waits for it.
    thread::sleep(Duration::from_millis(200));
    assert!(!closing.is_finished());
    assert!(matches!(client.read(), Err(Error::ConnectionClosed)));
    closing.join().unwrap();
}

#[test]
fn a_websocket_can_end_without_waiting() {
    let (mut client, mut s) = websocket();
    s.close(false);
    drop(s);
    assert!(matches!(client.read(), Ok(Message::Close(Some(_)))));
}

#[test]
fn the_clients_closing_message_gets_an_answer() {
    let (mut client, mut s) = websocket();
    client.close(None).unwrap();
    s.read_line().unwrap_err();
    s.close(true);
    drop(s);
    let error = iter::repeat_with(|| client.read()).find_map(Result::err);
    assert!(matches!(error, Some(Error::ConnectionClosed)), "{error:?}");
}
