use std::io::{ErrorKind, Write};
use std::net::TcpStream;
use std::thread;
use std::time::Duration;

use tungstenite::protocol::frame::Frame;
use tungstenite::protocol::frame::coding::{Data, OpCode};
use tungstenite::{Message, WebSocket};

use crate::support::net::websocket;

/// Send one message, with a frame for each of `parts`.
fn send_parts(client: &mut WebSocket<TcpStream>, parts: &[&[u8]]) {
    for (i, part) in parts.iter().enumerate() {
        let kind = if i == 0 { Data::Binary } else { Data::Continue };
        let frame = Frame::message(part.to_vec(), OpCode::Data(kind), i == parts.len() - 1);
        client.send(Message::Frame(frame)).unwrap();
    }
}

/// Data in which neighbouring bytes differ.
fn data(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i % 251) as u8).collect()
}

#[test]
fn a_chunk_may_come_in_frames_of_any_size() {
    // The head has its length in 1, 3 or 9 bytes, and each frame a mask of its own.
    let sizes = [1, 0, 125, 126, 7, 65_535, 65_536, 200_001, 0];
    let data = data(sizes.iter().sum());
    let mut rest = &data[..];
    let parts = sizes.map(|size| rest.split_off(..size).unwrap());
    for one_message in [true, false] {
        for chunk in [1, 3, 4096, 65_536, data.len()] {
            let (mut client, mut s) = websocket();
            thread::scope(|scope| {
                scope.spawn(|| {
                    if one_message {
                        send_parts(&mut client, &parts);
                    } else {
                        for part in parts {
                            send_parts(&mut client, &[part]);
                        }
                    }
                });
                for expected in data.chunks_exact(chunk) {
                    assert_eq!(s.read_chunk(chunk).unwrap(), expected[chunk - 1], "{chunk}");
                }
            });
        }
    }
}

#[test]
fn a_frame_may_arrive_byte_by_byte() {
    let (mut client, mut s) = websocket();
    let sent = thread::spawn(move || {
        // "PUT\n", then 200 bytes, both with the mask 1, 2, 3, 4.
        let line = [
            0x81,
            0x84,
            1,
            2,
            3,
            4,
            b'P' ^ 1,
            b'U' ^ 2,
            b'T' ^ 3,
            b'\n' ^ 4,
        ];
        let head = [0x82, 0xFE, 0, 200, 1, 2, 3, 4];
        for byte in line.iter().chain(&head).chain(&[0x55; 200]) {
            client.get_mut().write_all(&[*byte]).unwrap();
            thread::sleep(Duration::from_micros(100));
        }
        client
    });
    assert_eq!(s.read_line().unwrap(), "PUT");
    assert_eq!(s.read_chunk(199).unwrap(), 0x55 ^ 3);
    assert_eq!(s.read_chunk(1).unwrap(), 0x55 ^ 4);
    sent.join().unwrap();
}

/// The data must not get into the WebSocket library, which would refuse it.
#[test]
fn an_upload_may_start_before_the_answer() {
    let (mut client, mut s) = websocket();
    client.write(Message::text("PUT\n")).unwrap();
    client.write(Message::binary(data(100_000))).unwrap();
    client.flush().unwrap();
    assert_eq!(s.read_line().unwrap(), "PUT");
    assert_eq!(s.read_chunk(100_000).unwrap(), (99_999 % 251) as u8);
}

#[test]
fn what_a_message_has_after_the_last_chunk_is_ignored() {
    let long = data(100_000);
    let cases: [&[&[u8]]; 6] = [
        &[b"1234567"],
        &[&long],
        &[b"1234", b"567"],
        &[b"1234", b""],
        &[b"12", b"345", b"", &long, b"6"],
        &[&long, &long],
    ];
    for parts in cases {
        let (mut client, mut s) = websocket();
        thread::scope(|scope| {
            scope.spawn(|| {
                send_parts(&mut client, parts);
                client.send(Message::text("PING\n")).unwrap();
                client.send(Message::binary(&b"next"[..])).unwrap();
            });
            s.read_chunk(4).unwrap();
            s.end_upload().unwrap();
            assert_eq!(s.read_line().unwrap(), "PING");
            // The next upload starts with its own message.
            assert_eq!(s.read_chunk(4).unwrap(), b't');
        });
    }
}

#[test]
fn a_ping_in_an_upload_gets_its_answer_at_once() {
    let (mut client, mut s) = websocket();
    let first = Frame::message(&b"12"[..], OpCode::Data(Data::Binary), false);
    client.send(Message::Frame(first)).unwrap();
    client.send(Message::Ping("hello".into())).unwrap();
    let upload = thread::spawn(move || (s.read_chunk(4).unwrap(), s));
    assert_eq!(client.read().unwrap(), Message::Pong("hello".into()));
    let second = Frame::message(&b"3456"[..], OpCode::Data(Data::Continue), false);
    client.send(Message::Frame(second)).unwrap();
    let (byte, mut s) = upload.join().unwrap();
    assert_eq!(byte, b'4');

    // Also between the end of the upload and that of its message.
    client.send(Message::Ping("again".into())).unwrap();
    let last = Frame::message(&b"7"[..], OpCode::Data(Data::Continue), true);
    client.send(Message::Frame(last)).unwrap();
    s.end_upload().unwrap();
    assert_eq!(client.read().unwrap(), Message::Pong("again".into()));
    client.send(Message::text("QUIT\n")).unwrap();
    assert_eq!(s.read_line().unwrap(), "QUIT");
}

#[test]
fn a_client_may_leave_in_the_middle_of_a_chunk() {
    let (mut client, mut s) = websocket();
    client.send(Message::binary(&b"12"[..])).unwrap();
    client.close(None).unwrap();
    assert_eq!(
        s.read_chunk(4).unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );

    // Without the closing message, in the data of a frame or before the next one.
    for sent in [
        &[0x82, 0x84, 0, 0, 0, 0, 1][..],
        &[0x82, 0x81, 0, 0, 0, 0, 1],
    ] {
        let (mut client, mut s) = websocket();
        client.get_mut().write_all(sent).unwrap();
        drop(client);
        assert_eq!(
            s.read_chunk(4).unwrap_err().kind(),
            ErrorKind::ConnectionReset
        );
    }
}

/// Otherwise the line would count as data of the upload, and the client would wait for an answer.
#[test]
fn a_message_within_another_one_is_refused() {
    for kind in [Data::Text, Data::Binary] {
        let (mut client, mut s) = websocket();
        let start = Frame::message(&b"1234"[..], OpCode::Data(Data::Binary), false);
        client.send(Message::Frame(start)).unwrap();
        let line = Frame::message(&b"PING\n"[..], OpCode::Data(kind), true);
        client.send(Message::Frame(line)).unwrap();
        assert_eq!(s.read_chunk(4).unwrap(), b'4');
        assert_eq!(s.end_upload().unwrap_err().kind(), ErrorKind::Other);
    }
}

#[test]
fn an_upload_with_wrong_frames_is_refused() {
    for (what, frame) in [
        ("no mask", &[0x82, 0x04, 1, 2, 3, 4][..]),
        ("reserved bit", &[0xC2, 0x84, 0, 0, 0, 0, 1, 2, 3, 4]),
        ("unknown kind", &[0x83, 0x84, 0, 0, 0, 0, 1, 2, 3, 4]),
        (
            "goes on without a start",
            &[0x80, 0x84, 0, 0, 0, 0, 1, 2, 3, 4],
        ),
    ] {
        let (mut client, mut s) = websocket();
        client.get_mut().write_all(frame).unwrap();
        assert_eq!(
            s.read_chunk(4).unwrap_err().kind(),
            ErrorKind::Other,
            "{what}"
        );
    }
}
