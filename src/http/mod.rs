// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

//! The HTTP part of a connection: the request, which may be answered here, and the upgrade.

pub mod ip;
mod upgrade;
pub mod version;

pub use upgrade::{Upgrade, detect_and_upgrade};

use std::io::{self, Read, Write};

use crate::config::constants::HSTS_HEADER;
use crate::logger::cut_long_words;

/// The first byte of a TLS connection. No HTTP request starts with it.
const TLS_HANDSHAKE: u8 = 0x16;

/// How long the head of a request may be.
const MAX_HEAD: usize = 8192;

/// The head of a request. A body is left on the connection. Lines end with `\r\n`, or `\n` alone.
pub struct Request(String);

impl Request {
    /// Read up to the blank line after the headers. Byte by byte, as whatever follows belongs
    /// to someone else. With TLS such a line may never come, so there the first byte is all.
    pub fn read(client: &mut impl Read) -> io::Result<Self> {
        let mut head = Vec::with_capacity(1024);
        let mut byte = [0];
        while !head.ends_with(b"\n\r\n") && !head.ends_with(b"\n\n") {
            if head.len() > MAX_HEAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP request too large",
                ));
            }
            client.read_exact(&mut byte)?;
            head.push(byte[0]);
            if head == [TLS_HANDSHAKE] {
                break;
            }
        }
        Ok(Self(String::from_utf8_lossy(&head).into_owned()))
    }

    /// True if the client speaks TLS, not HTTP. Then there is nothing else in here.
    pub fn is_tls(&self) -> bool {
        self.0.as_bytes() == [TLS_HANDSHAKE]
    }

    /// The head for the log, see [`cut_long_words`].
    pub fn text(&self) -> String {
        cut_long_words(self.0.trim_end())
    }

    pub fn method(&self) -> &str {
        self.word(0)
    }

    /// True if the request is for `path`, with or without a query string.
    pub fn is_for(&self, path: &str) -> bool {
        self.word(1).split('?').next() == Some(path)
    }

    /// A word of the first line, such as `GET /ip HTTP/1.1`.
    fn word(&self, index: usize) -> &str {
        let line = self.0.lines().next().unwrap_or("");
        line.split(' ').nth(index).unwrap_or("")
    }

    /// The values of all headers called `name`, in upper or lower case.
    pub fn headers(&self, name: &str) -> impl Iterator<Item = &str> {
        self.0.lines().skip(1).filter_map(move |line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    /// The value of the first header called `name`.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers(name).next()
    }

    /// How long the body is: nothing without a `Content-Length`.
    pub fn content_length(&self) -> io::Result<u64> {
        let Some(length) = self.header("Content-Length") else {
            return Ok(0);
        };
        length
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad Content-Length"))
    }
}

/// The answer to a request.
#[must_use]
pub struct Response {
    status: &'static str,
    /// The header lines about the connection, which come first.
    connection: String,
    /// All other header lines.
    headers: String,
    /// `None` if there is none: another protocol follows, or only the head was requested.
    body: Option<String>,
}

impl Response {
    /// An answer without a body. The connection ends after it.
    pub fn new(status: &'static str) -> Self {
        Self {
            status,
            connection: line("Connection", "close"),
            headers: String::new(),
            body: Some(String::new()),
        }
    }

    /// The same for what browsers may also request from the pages of other sites.
    pub fn cross_origin(request: &Request, status: &'static str) -> Self {
        let response = Self::new(status);
        if request.header("Origin").is_some() {
            response.header("Access-Control-Allow-Origin", "*")
        } else {
            response
        }
    }

    /// The connection goes on with `protocol`.
    pub fn switch_to(protocol: &str) -> Self {
        Self {
            status: "101 Switching Protocols",
            connection: line("Connection", "Upgrade"),
            headers: String::new(),
            body: None,
        }
        .connection_header("Upgrade", protocol)
    }

    /// A header about the connection, such as `Upgrade`.
    pub fn connection_header(mut self, name: &str, value: &str) -> Self {
        self.connection.push_str(&line(name, value));
        self
    }

    /// Any other header.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push_str(&line(name, value));
        self
    }

    pub fn body(mut self, content_type: &str, body: String) -> Self {
        self.body = Some(body);
        self.header("Content-Type", content_type)
    }

    /// The answer to a `HEAD` request: it says how long the body is, but leaves it out.
    pub fn without_body(mut self) -> Self {
        let length = self.body.take().unwrap_or_default().len();
        self.header("Content-Length", &length.to_string())
    }

    /// The number of the status, for the log.
    pub fn code(&self) -> &str {
        &self.status[..3]
    }

    /// `add_hsts` adds the header that tells browsers to use only HTTPS from now on.
    pub fn send(&self, client: &mut impl Write, add_hsts: bool) -> io::Result<()> {
        let Self {
            status,
            connection,
            headers,
            body,
        } = self;
        let hsts = if add_hsts { HSTS_HEADER } else { "" };
        let mut text = format!("HTTP/1.1 {status}\r\n{connection}{hsts}{headers}");
        if let Some(body) = body {
            text.push_str(&line("Content-Length", &body.len().to_string()));
        }
        text.push_str("\r\n");
        text.push_str(body.as_deref().unwrap_or(""));
        client.write_all(text.as_bytes())?;
        client.flush()
    }
}

fn line(name: &str, value: &str) -> String {
    format!("{name}: {value}\r\n")
}
