//! The client's side of an RMBT session, over a raw connection or WebSocket.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;

use rmbt_server::stream::Stream;
use tungstenite::{Message, WebSocket};

use crate::support::net::{raw, websocket};

pub enum Client<S = TcpStream> {
    Raw(BufReader<S>),
    WebSocket(Box<WebSocket<S>>),
}

/// A client and the server's stream it is connected to, after the HTTP upgrade.
pub fn session(over_websocket: bool) -> (Client, Stream) {
    if over_websocket {
        let (client, stream) = websocket();
        (Client::WebSocket(Box::new(client)), stream)
    } else {
        let (client, stream) = raw();
        (Client::Raw(BufReader::new(client)), stream)
    }
}

impl<S: Read + Write> Client<S> {
    /// Upgrade a new connection with an HTTP request, as a real client does.
    pub fn connect(mut stream: S, over_websocket: bool) -> Self {
        if over_websocket {
            let (socket, _) = tungstenite::client("ws://localhost/rmbt", stream)
                .unwrap_or_else(|e| panic!("{e}"));
            return Client::WebSocket(Box::new(socket));
        }
        stream
            .write_all(b"GET /rmbt HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: RMBT\r\n\r\n")
            .unwrap();
        let mut client = Client::Raw(BufReader::new(stream));
        assert_eq!(client.line(), "HTTP/1.1 101 Switching Protocols\r\n");
        loop {
            match client.line().as_str() {
                "\r\n" => return client,
                "" => panic!("the answer to the upgrade is incomplete"),
                _ => {}
            }
        }
    }

    /// Send a line; the newline is added.
    pub fn send(&mut self, line: &str) {
        let line = format!("{line}\n");
        match self {
            Client::Raw(c) => c.get_mut().write_all(line.as_bytes()).unwrap(),
            Client::WebSocket(c) => c.send(Message::text(line)).unwrap(),
        }
    }

    /// Send a chunk of `size` bytes that ends with `last`.
    pub fn send_chunk(&mut self, size: usize, last: u8) {
        let mut chunk = vec![0x55; size];
        chunk[size - 1] = last;
        self.send_data(&chunk);
    }

    /// Send data in one piece, over WebSocket as one message.
    pub fn send_data(&mut self, data: &[u8]) {
        match self {
            Client::Raw(c) => c.get_mut().write_all(data).unwrap(),
            Client::WebSocket(c) => c.send(Message::binary(data.to_vec())).unwrap(),
        }
    }

    /// The next line, with its newline; empty at the end of a raw connection.
    pub fn line(&mut self) -> String {
        match self {
            Client::Raw(c) => {
                let mut line = String::new();
                c.read_line(&mut line).unwrap();
                line
            }
            Client::WebSocket(c) => match c.read().unwrap() {
                Message::Text(line) => line.to_string(),
                other => panic!("expected a line, got {} bytes: {other:.40}", other.len()),
            },
        }
    }

    /// The next chunk, which must have `size` bytes.
    pub fn chunk(&mut self, size: usize) -> Vec<u8> {
        match self {
            Client::Raw(c) => {
                let mut chunk = vec![0; size];
                c.read_exact(&mut chunk).unwrap();
                chunk
            }
            Client::WebSocket(c) => match c.read().unwrap() {
                Message::Binary(chunk) if chunk.len() == size => chunk.to_vec(),
                other => panic!("expected a chunk of {size} bytes, got {}", other.len()),
            },
        }
    }
}
