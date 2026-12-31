//! The frames that a WebSocket client sends.

use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Cursor, ErrorKind, Read, Write};

use tungstenite::protocol::frame::FrameHeader;
use tungstenite::protocol::frame::coding::{Control, Data, OpCode};

use crate::config::constants::{MAX_LINE_LENGTH, READ_BUFFER_SIZE};
use crate::stream::Transport;

/// The connection as the WebSocket library sees it.
///
/// The library keeps a message until it is complete, up to 4 MiB for one chunk. So the data of an
/// upload goes past it, see `take_data`. The library reads all the rest: lines, pings and the
/// closing message.
pub struct Frames {
    reader: BufReader<Transport>,
    /// What the library has not read yet of the current frame's head.
    head: VecDeque<u8>,
    header: FrameHeader,
    /// The length of the current frame's data, and how much of it has been read.
    length: u64,
    position: u64,
    /// More data of the last message in an upload is to come.
    pub unfinished: bool,
    /// The server has said goodbye: everything but the client's closing message is ignored.
    pub closing: bool,
}

impl Frames {
    pub fn new(transport: Transport) -> Self {
        Self {
            reader: BufReader::with_capacity(READ_BUFFER_SIZE, transport),
            head: VecDeque::new(),
            header: FrameHeader::default(),
            length: 0,
            position: 0,
            unfinished: false,
            closing: false,
        }
    }

    pub fn transport(&self) -> &Transport {
        self.reader.get_ref()
    }

    pub fn transport_mut(&mut self) -> &mut Transport {
        self.reader.get_mut()
    }

    /// Take at most `most` bytes of an upload. Returns how many it took, which may be none, and the
    /// last of them. `None` if it is the library's turn: with another kind of frame, one that is
    /// not allowed, or the end of the connection.
    pub fn take_data(&mut self, most: usize) -> io::Result<Option<(usize, u8)>> {
        if !self.next_frame()? {
            return Ok(None);
        }
        let header = &self.header;
        let is_new = !self.head.is_empty();
        let is_data = match header.opcode {
            OpCode::Control(Control::Close) => false,
            _ if self.closing => true,
            OpCode::Control(_) => false,
            OpCode::Data(Data::Continue) => self.unfinished,
            OpCode::Data(_) if self.unfinished && is_new => {
                return Err(io::Error::other("a message within another one"));
            }
            OpCode::Data(_) => true,
        };
        let is_allowed = !(header.rsv1 || header.rsv2 || header.rsv3);
        let Some(mask) = header.mask.filter(|_| is_data && is_allowed) else {
            return Ok(None);
        };
        self.head.clear();

        let left = self.length - self.position;
        let most = usize::try_from(left).map_or(most, |left| left.min(most));
        let mut taken = (0, 0);
        if most > 0 {
            taken = take(&mut self.reader, most)?;
            if taken.0 == 0 {
                return Ok(None);
            }
            self.position += taken.0 as u64;
            taken.1 ^= mask[((self.position - 1) % 4) as usize];
        }
        self.unfinished = self.position < self.length || !self.header.is_final;
        Ok(Some(taken))
    }

    /// Read the head of the next frame, if the current one is over. False at the end of the
    /// connection.
    fn next_frame(&mut self) -> io::Result<bool> {
        if !self.head.is_empty() || self.position < self.length {
            return Ok(true);
        }
        if !wait_for_data(&mut self.reader)? {
            return Ok(false);
        }
        let mut head = vec![0; 2];
        self.reader.read_exact(&mut head)?;
        let length_size = match head[1] & 0x7F {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let mask_size = if head[1] & 0x80 == 0 { 0 } else { 4 };
        head.resize(2 + length_size + mask_size, 0);
        self.reader.read_exact(&mut head[2..])?;

        let parsed = FrameHeader::parse(&mut Cursor::new(&head)).map_err(io::Error::other)?;
        (self.header, self.length) = parsed.ok_or(ErrorKind::InvalidData)?;
        self.position = 0;
        self.head = head.into();
        Ok(true)
    }
}

/// For the library. It gets no more than one frame at a time, so it never has data of an upload
/// that starts with the next one.
impl Read for Frames {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.next_frame()? {
            return Ok(0);
        }
        if !self.head.is_empty() {
            // The library would refuse it as well, but could not go on reading then.
            if self.length > MAX_LINE_LENGTH as u64 {
                return Err(io::Error::new(ErrorKind::InvalidData, "line too long"));
            }
            return self.head.read(buf);
        }
        let read = (&mut self.reader)
            .take(self.length - self.position)
            .read(buf)?;
        self.position += read as u64;
        Ok(read)
    }
}

impl Write for Frames {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.transport_mut().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.transport_mut().flush()
    }
}

/// Take at most `most` bytes that have arrived, or wait for some. Returns how many, 0 at the end of
/// the connection, and the last of them.
pub fn take(reader: &mut BufReader<Transport>, most: usize) -> io::Result<(usize, u8)> {
    wait_for_data(reader)?;
    let data = reader.buffer();
    let data = &data[..data.len().min(most)];
    let taken = (data.len(), data.last().copied().unwrap_or(0));
    reader.consume(taken.0);
    Ok(taken)
}

/// False at the end of the connection.
fn wait_for_data(reader: &mut BufReader<Transport>) -> io::Result<bool> {
    loop {
        match reader.fill_buf() {
            Ok(data) => return Ok(!data.is_empty()),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}
