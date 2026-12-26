//! Outbound connections of a simple-mode VM that was created with internet
//! access (ADR 0105). The VM has no network card. A proxy on its loopback
//! hands every accepted connection to the host over one virtio port of its
//! own, and the host decides where it may go.
//!
//! This module is the transport, for both ends: many streams over one pair of
//! byte streams. A frame is `kind: u8, id: u32, length: u16, payload`, with
//! big-endian numbers. Only one end opens streams: here the guest, and on the
//! port of [`super::ingress`], which uses the same transport, the host.
//!
//! Each direction of a stream starts with [`WINDOW`] bytes of credit, and the
//! reader hands credit back as it consumes. So the thread that reads the link
//! never waits for a slow stream, and what a stream may buffer is bounded.

use std::collections::{HashMap, VecDeque};
use std::io::{self, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

pub const EGRESS_PORT: &str = "org.arxcovo.simple.egress.0";
/// The proxy's address on the VM's own loopback.
pub const PROXY_ADDRESS: &str = "127.0.0.1:3128";
/// What makes ordinary programs in the VM use the proxy.
pub const PROXY_ENVIRONMENT: [(&str, &str); 5] = [
    ("http_proxy", "http://127.0.0.1:3128"),
    ("https_proxy", "http://127.0.0.1:3128"),
    ("HTTP_PROXY", "http://127.0.0.1:3128"),
    ("HTTPS_PROXY", "http://127.0.0.1:3128"),
    ("no_proxy", "localhost,127.0.0.1"),
];
pub const MAX_STREAMS: usize = 64;
/// Payload bytes of one data frame.
pub const MAX_DATA: usize = 16 * 1024;
/// Unconsumed bytes one direction of a stream may hold.
pub const WINDOW: u32 = 256 * 1024;
/// How long a finished connection may take to be closed by its other end.
pub const LINGER: Duration = Duration::from_secs(5);
/// A local program that stops reading for this long loses its connection.
const STALLED: Duration = Duration::from_mins(2);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Open {
        id: u32,
    },
    Data {
        id: u32,
        bytes: Vec<u8>,
    },
    /// The sender has consumed this much and can take as much again.
    Credit {
        id: u32,
        bytes: u32,
    },
    /// No more data from the sender, who may still receive.
    Finish {
        id: u32,
    },
    /// Both directions end at once, and what is in flight is dropped.
    Reset {
        id: u32,
    },
}

fn violation() -> io::Error {
    ErrorKind::InvalidData.into()
}

impl Frame {
    /// # Errors
    ///
    /// The payload has a length no reader would accept, or the write failed.
    pub fn write(&self, writer: &mut impl Write) -> io::Result<()> {
        let credit;
        let (kind, id, payload): (u8, u32, &[u8]) = match self {
            Self::Open { id } => (1, *id, &[]),
            Self::Data { id, bytes } => (2, *id, bytes),
            Self::Credit { id, bytes } => {
                credit = bytes.to_be_bytes();
                (3, *id, &credit)
            }
            Self::Finish { id } => (4, *id, &[]),
            Self::Reset { id } => (5, *id, &[]),
        };
        if payload.len() > MAX_DATA || (kind == 2 && payload.is_empty()) {
            return Err(violation());
        }
        let length = u16::try_from(payload.len()).map_err(|_| violation())?;
        let mut frame = Vec::with_capacity(7 + payload.len());
        frame.push(kind);
        frame.extend(id.to_be_bytes());
        frame.extend(length.to_be_bytes());
        frame.extend(payload);
        writer.write_all(&frame)?;
        writer.flush()
    }

    /// The next frame, or `None` at an end between two frames.
    ///
    /// # Errors
    ///
    /// The read failed, or the bytes are not a frame.
    pub fn read(reader: &mut impl Read) -> io::Result<Option<Self>> {
        let mut head = [0; 7];
        loop {
            match reader.read(&mut head[..1]) {
                Ok(0) => return Ok(None),
                Ok(_) => break,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        reader.read_exact(&mut head[1..])?;
        let [kind, a, b, c, d, high, low] = head;
        let id = u32::from_be_bytes([a, b, c, d]);
        let length = usize::from(u16::from_be_bytes([high, low]));
        Ok(Some(match (kind, length) {
            (1, 0) => Self::Open { id },
            (2, 1..=MAX_DATA) => {
                let mut bytes = vec![0; length];
                reader.read_exact(&mut bytes)?;
                Self::Data { id, bytes }
            }
            (3, 4) => {
                let mut bytes = [0; 4];
                reader.read_exact(&mut bytes)?;
                let bytes = u32::from_be_bytes(bytes);
                Self::Credit { id, bytes }
            }
            (4, 0) => Self::Finish { id },
            (5, 0) => Self::Reset { id },
            _ => return Err(violation()),
        }))
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

struct State {
    received: VecDeque<u8>,
    /// Consumed, but not yet handed back as credit.
    consumed: u32,
    /// What may still be sent.
    credit: u32,
    /// Our side has finished.
    finished: bool,
    /// The other side has finished.
    ended: bool,
    reset: bool,
    active: Instant,
}

struct Slot {
    state: Mutex<State>,
    changed: Condvar,
}

impl Slot {
    /// Wait until `ready`, for at most `limit`. False if it never was.
    fn wait(
        &self,
        limit: Option<Duration>,
        ready: impl Fn(&State) -> bool,
    ) -> (MutexGuard<'_, State>, bool) {
        let state = lock(&self.state);
        let Some(limit) = limit else {
            let state = self
                .changed
                .wait_while(state, |state| !ready(state))
                .unwrap_or_else(PoisonError::into_inner);
            return (state, true);
        };
        let (state, waited) = self
            .changed
            .wait_timeout_while(state, limit, |state| !ready(state))
            .unwrap_or_else(PoisonError::into_inner);
        (state, !waited.timed_out())
    }
}

#[derive(Default)]
struct Table {
    streams: HashMap<u32, Arc<Slot>>,
    last: u32,
    closed: bool,
}

/// One end of the connection between guest and host.
///
/// Locks are taken in the order writer, stream, table, and never backwards.
/// Ending a stream and telling the other end are one step under the writer's
/// lock, so both ends agree on how many streams there are.
pub struct Link {
    writer: Mutex<Box<dyn Write + Send>>,
    table: Mutex<Table>,
    freed: Condvar,
}

impl Link {
    #[must_use]
    pub fn new(writer: impl Write + Send + 'static) -> Arc<Self> {
        Arc::new(Self {
            writer: Mutex::new(Box::new(writer)),
            table: Mutex::default(),
            freed: Condvar::new(),
        })
    }

    fn add(self: &Arc<Self>, table: &mut Table, id: u32) -> Stream {
        let slot = Arc::new(Slot {
            state: Mutex::new(State {
                received: VecDeque::new(),
                consumed: 0,
                credit: WINDOW,
                finished: false,
                ended: false,
                reset: false,
                active: Instant::now(),
            }),
            changed: Condvar::new(),
        });
        table.last = id;
        table.streams.insert(id, slot.clone());
        Stream {
            link: self.clone(),
            slot,
            id,
        }
    }

    /// With the stream's state still locked, so whoever sees that a stream is
    /// over also finds its place free.
    fn remove_if_over(&self, id: u32, state: &State) {
        if state.over() {
            lock(&self.table).streams.remove(&id);
            self.freed.notify_all();
        }
    }

    /// Wait until another stream may be opened. False once the link is gone.
    #[must_use]
    pub fn vacancy(&self) -> bool {
        let full = |table: &mut Table| !table.closed && table.streams.len() >= MAX_STREAMS;
        let table = self
            .freed
            .wait_while(lock(&self.table), full)
            .unwrap_or_else(PoisonError::into_inner);
        !table.closed
    }

    /// How many more streams there is a place for right now, without waiting.
    /// `None` once the link is gone.
    #[must_use]
    pub fn places(&self) -> Option<usize> {
        let table = lock(&self.table);
        (!table.closed).then(|| MAX_STREAMS.saturating_sub(table.streams.len()))
    }

    /// Open a stream. For one end of a link only.
    ///
    /// # Errors
    ///
    /// The link is gone, or it already carries [`MAX_STREAMS`].
    pub fn open(self: &Arc<Self>) -> io::Result<Stream> {
        self.open_reserving(0)
    }

    /// Open a stream while reserving capacity for other clients. Admission and
    /// the reservation check are atomic even with concurrent inbound clients.
    ///
    /// # Errors
    ///
    /// The link is closed, unavailable, or has too few free slots.
    pub fn open_reserving(self: &Arc<Self>, reserve: usize) -> io::Result<Stream> {
        let mut writer = lock(&self.writer);
        let stream = {
            let mut table = lock(&self.table);
            if table.closed || table.streams.len() >= MAX_STREAMS.saturating_sub(reserve) {
                return Err(ErrorKind::NotConnected.into());
            }
            let id = table.last.checked_add(1).ok_or_else(violation)?;
            self.add(&mut table, id)
        };
        let sent = Frame::Open { id: stream.id }.write(&mut *writer);
        // Dropping the stream takes the writer again.
        drop(writer);
        sent.map(|()| stream)
    }

    /// Read the link to its end, which ends every stream. `accept` gets each
    /// stream the other end opens and must not block; without it, opening one
    /// is a violation.
    ///
    /// # Errors
    ///
    /// The read failed or the other end broke the protocol.
    pub fn run(
        self: &Arc<Self>,
        reader: impl Read,
        mut accept: Option<&mut dyn FnMut(Stream)>,
    ) -> io::Result<()> {
        let mut reader = BufReader::with_capacity(2 * MAX_DATA, reader);
        let result = loop {
            match Frame::read(&mut reader) {
                Ok(Some(frame)) => {
                    if let Err(error) = self.receive(frame, &mut accept) {
                        break Err(error);
                    }
                }
                Ok(None) => break Ok(()),
                Err(error) => break Err(error),
            }
        };
        let streams = {
            let mut table = lock(&self.table);
            table.closed = true;
            std::mem::take(&mut table.streams)
        };
        self.freed.notify_all();
        for slot in streams.into_values() {
            lock(&slot.state).reset = true;
            slot.changed.notify_all();
        }
        result
    }

    fn receive(
        self: &Arc<Self>,
        frame: Frame,
        accept: &mut Option<&mut dyn FnMut(Stream)>,
    ) -> io::Result<()> {
        let (Frame::Open { id }
        | Frame::Data { id, .. }
        | Frame::Credit { id, .. }
        | Frame::Finish { id }
        | Frame::Reset { id }) = frame;
        if let Frame::Open { .. } = frame {
            let accept = accept.as_mut().ok_or_else(violation)?;
            let stream = {
                let mut table = lock(&self.table);
                if id <= table.last || table.streams.len() >= MAX_STREAMS {
                    return Err(violation());
                }
                self.add(&mut table, id)
            };
            accept(stream);
            return Ok(());
        }
        let slot = lock(&self.table).streams.get(&id).cloned();
        // The other end may not know yet that this stream is over.
        let Some(slot) = slot else { return Ok(()) };
        {
            let mut state = lock(&slot.state);
            match frame {
                Frame::Data { bytes, .. } => {
                    let held = state.received.len() + state.consumed as usize;
                    if state.ended || held + bytes.len() > WINDOW as usize {
                        return Err(violation());
                    }
                    state.received.extend(bytes);
                    state.active = Instant::now();
                }
                Frame::Credit { bytes, .. } => {
                    state.credit = state
                        .credit
                        .checked_add(bytes)
                        .filter(|credit| *credit <= WINDOW)
                        .ok_or_else(violation)?;
                }
                Frame::Finish { .. } => state.ended = true,
                Frame::Reset { .. } | Frame::Open { .. } => state.reset = true,
            }
            self.remove_if_over(id, &state);
        }
        slot.changed.notify_all();
        Ok(())
    }
}

impl State {
    fn over(&self) -> bool {
        self.reset || (self.finished && self.ended)
    }
}

/// One connection. One thread may read it while another writes. Dropping it
/// resets it, unless both sides have finished.
pub struct Stream {
    link: Arc<Link>,
    slot: Arc<Slot>,
    id: u32,
}

impl Stream {
    /// Some bytes, or 0 once the other side has finished and all of its bytes
    /// were read.
    ///
    /// # Errors
    ///
    /// `ConnectionReset`, or `TimedOut` if nothing arrived within `limit`.
    pub fn read(&self, buffer: &mut [u8], limit: Option<Duration>) -> io::Result<usize> {
        let ready = |state: &State| state.reset || state.ended || !state.received.is_empty();
        let (count, credit) = {
            let (mut state, ready) = self.slot.wait(limit, ready);
            if state.reset {
                return Err(ErrorKind::ConnectionReset.into());
            }
            if !ready {
                return Err(ErrorKind::TimedOut.into());
            }
            let count = state.received.read(buffer)?;
            state.consumed += u32::try_from(count).map_err(|_| violation())?;
            // Not for every read, and not to a side that sends no more.
            let credit = if state.consumed >= WINDOW / 4 && !state.ended {
                std::mem::take(&mut state.consumed)
            } else {
                0
            };
            (count, credit)
        };
        if credit > 0 {
            let (id, bytes) = (self.id, credit);
            Frame::Credit { id, bytes }.write(&mut *lock(&self.link.writer))?;
        }
        Ok(count)
    }

    /// # Errors
    ///
    /// `ConnectionReset`, or `TimedOut` if the other side took nothing for
    /// `limit`.
    pub fn write_all(&self, mut bytes: &[u8], limit: Option<Duration>) -> io::Result<()> {
        while !bytes.is_empty() {
            let count = {
                let ready = |state: &State| state.reset || state.credit > 0;
                let (mut state, ready) = self.slot.wait(limit, ready);
                if state.reset || state.finished {
                    return Err(ErrorKind::ConnectionReset.into());
                }
                if !ready {
                    return Err(ErrorKind::TimedOut.into());
                }
                let count = bytes.len().min(MAX_DATA).min(state.credit as usize);
                state.credit -= u32::try_from(count).map_err(|_| violation())?;
                state.active = Instant::now();
                count
            };
            let (now, later) = bytes.split_at(count);
            let (id, data) = (self.id, now.to_vec());
            Frame::Data { id, bytes: data }.write(&mut *lock(&self.link.writer))?;
            bytes = later;
        }
        Ok(())
    }

    fn end(&self, frame: &Frame, change: impl FnOnce(&mut State)) {
        let mut writer = lock(&self.link.writer);
        {
            let mut state = lock(&self.slot.state);
            if state.over() || (state.finished && matches!(frame, Frame::Finish { .. })) {
                return;
            }
            change(&mut state);
            self.link.remove_if_over(self.id, &state);
        }
        // A broken link ends all streams by itself.
        let _ = frame.write(&mut *writer);
        self.slot.changed.notify_all();
    }

    /// Nothing more will be written; reading goes on.
    pub fn finish(&self) {
        self.end(&Frame::Finish { id: self.id }, |state| {
            state.finished = true;
        });
    }

    pub fn reset(&self) {
        self.end(&Frame::Reset { id: self.id }, |state| state.reset = true);
    }

    /// Wait until the stream is reset or both sides have finished. Only the
    /// latter is `true`.
    pub fn wait_over(&self, limit: Option<Duration>) -> bool {
        let (state, _) = self.slot.wait(limit, State::over);
        state.over() && !state.reset
    }

    /// Wait for the stream's end for as long as data still passes, and reset it
    /// once none has for `limit`.
    pub fn settle(&self, limit: Duration) {
        let from = Instant::now();
        loop {
            let left = limit.saturating_sub(self.idle().min(from.elapsed()));
            if self.slot.wait(Some(left), State::over).0.over() {
                return;
            }
            if left.is_zero() {
                return self.reset();
            }
        }
    }

    /// How long no data has passed in either direction.
    #[must_use]
    pub fn idle(&self) -> Duration {
        lock(&self.slot.state).active.elapsed()
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.reset();
    }
}

/// The guest's proxy: hand every connection to `listener` to the host.
/// Returns once the link is gone.
///
/// # Errors
///
/// The thread that reads the link could not be started.
pub fn forward(
    listener: &TcpListener,
    reader: impl Read + Send + 'static,
    writer: impl Write + Send + 'static,
) -> io::Result<()> {
    let link = Link::new(writer);
    let incoming = link.clone();
    thread::Builder::new()
        .name("egress-link".into())
        .spawn(move || incoming.run(reader, None))?;
    // Beyond the limit, connections wait in the listener's queue.
    while link.vacancy() {
        let Ok((client, _)) = listener.accept() else {
            // Out of descriptors, or a client that has already left.
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        if let Ok(stream) = link.open() {
            // Without a thread, both ends of the connection are dropped.
            let _ = thread::Builder::new()
                .name("egress-stream".into())
                .spawn(move || carry(&stream, &client));
        }
    }
    Ok(())
}

fn carry(stream: &Stream, client: &TcpStream) {
    let _ = client.set_nodelay(true);
    let _ = client.set_write_timeout(Some(STALLED));
    thread::scope(|scope| {
        let upload = thread::Builder::new().spawn_scoped(scope, || match send(stream, client) {
            Ok(()) => stream.finish(),
            Err(_) => stream.reset(),
        });
        if upload.is_ok() && receive(stream, client).is_ok() {
            // Let the client read to the end before the connection closes.
            let _ = client.shutdown(Shutdown::Write);
            stream.wait_over(Some(LINGER));
        } else {
            stream.reset();
        }
        let _ = client.shutdown(Shutdown::Both);
    });
}

fn send(stream: &Stream, mut client: &TcpStream) -> io::Result<()> {
    let mut buffer = [0; MAX_DATA];
    loop {
        match client.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(count) => stream.write_all(&buffer[..count], None)?,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

fn receive(stream: &Stream, mut client: &TcpStream) -> io::Result<()> {
    let mut buffer = [0; MAX_DATA];
    loop {
        match stream.read(&mut buffer, None)? {
            0 => return Ok(()),
            count => client.write_all(&buffer[..count])?,
        }
    }
}
