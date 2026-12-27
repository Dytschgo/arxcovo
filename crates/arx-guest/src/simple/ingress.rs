//! Inbound connections of a simple-mode static VM (ADR 0105). The VM has no
//! network card. The host listens on the private addresses its owner has
//! configured and hands every connection to the guest over one virtio port of
//! its own, on the transport of [`super::egress`].
//!
//! Here only the host opens streams. The first two bytes of each one name the
//! port on the VM's own loopback, big-endian; everything after them, in both
//! directions, belongs to the two programs.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use super::egress::{Link, MAX_DATA, Stream};

pub const INGRESS_PORT: &str = "org.arxcovo.simple.ingress.0";
/// For the two bytes that name the port, and then again for connecting to it.
const CONNECT: Duration = Duration::from_secs(10);
/// A program that takes nothing for this long loses its connection.
const STALLED: Duration = Duration::from_mins(2);
/// How long a connection that one side has finished may stay silent. One that
/// is open in both directions may be silent for any time, as `WebSockets` are.
const HALF_OPEN: Duration = Duration::from_mins(2);
/// On Windows, shutting a socket down does not wake a thread that already reads
/// from it. So the read ends this often, to see whether it is still wanted.
const LOOK: Option<Duration> = if cfg!(windows) {
    Some(Duration::from_millis(200))
} else {
    None
};

/// The host's end: a new stream for one accepted connection, once there is a
/// place for it.
///
/// # Errors
///
/// The link is gone.
pub fn open(link: &Arc<Link>) -> io::Result<Stream> {
    while link.vacancy() {
        if let Ok(stream) = link.open() {
            return Ok(stream);
        }
        // Another listener was faster, or the link is about to end.
        thread::sleep(Duration::from_millis(5));
    }
    Err(ErrorKind::NotConnected.into())
}

/// The host's end: carry `client` to `guest_port` until both are done.
pub fn forward(stream: &Stream, client: &TcpStream, guest_port: u16) {
    if stream
        .write_all(&guest_port.to_be_bytes(), Some(STALLED))
        .is_ok()
    {
        relay(stream, client, HALF_OPEN);
    }
}

/// The guest's end: connect each stream the host opens to the port it names.
/// Returns once the link is gone.
///
/// # Errors
///
/// The read failed or the host broke the protocol.
pub fn serve(reader: impl Read, writer: impl Write + Send + 'static) -> io::Result<()> {
    let mut accept = |stream: Stream| {
        // Without a thread or a connection the stream is dropped, which
        // resets it, and the host closes its client's connection.
        let _ = thread::Builder::new()
            .name("ingress-stream".into())
            .spawn(move || {
                if let Ok(service) = connect(&stream, CONNECT) {
                    relay(&stream, &service, HALF_OPEN);
                }
            });
    };
    Link::new(writer).run(reader, Some(&mut accept))
}

fn connect(stream: &Stream, limit: Duration) -> io::Result<TcpStream> {
    let deadline = Instant::now() + limit;
    let mut port = [0; 2];
    let mut have = 0;
    while have < port.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        match stream.read(&mut port[have..], Some(left))? {
            0 => return Err(ErrorKind::UnexpectedEof.into()),
            count => have += count,
        }
    }
    let port = u16::from_be_bytes(port);
    if port == 0 {
        return Err(ErrorKind::InvalidInput.into());
    }
    TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), limit)
}

/// Each side may finish first and still receive the rest of the other's bytes.
fn relay(stream: &Stream, socket: &TcpStream, half_open: Duration) {
    let _ = socket.set_nodelay(true);
    let _ = socket.set_write_timeout(Some(STALLED));
    // Configure the reader before either direction can finish writing.
    // After both writers finish, macOS rejects this option even when the
    // socket still holds a complete reply.
    if socket.set_read_timeout(LOOK).is_err() {
        stream.reset();
        return;
    }
    let finished = OnceLock::new();
    let over = AtomicBool::new(false);
    thread::scope(|scope| {
        let sending = thread::Builder::new().spawn_scoped(scope, || {
            if send(stream, socket, &over, LOOK).is_ok() {
                let _ = finished.set(Instant::now());
                stream.finish();
            } else {
                stream.reset();
            }
        });
        if sending.is_ok() && receive(stream, socket, &finished, half_open).is_ok() {
            let _ = socket.shutdown(Shutdown::Write);
            stream.settle(half_open);
        } else {
            stream.reset();
        }
        // Ends the thread above, if it still waits for this side.
        over.store(true, Ordering::Release);
        let _ = socket.shutdown(Shutdown::Both);
    });
}

/// Until the program behind `socket` has finished, or `over` is set and the
/// read ends. With `look` that is soon, whatever the socket does.
fn send(
    stream: &Stream,
    mut socket: impl Read,
    over: &AtomicBool,
    look: Option<Duration>,
) -> io::Result<()> {
    let mut buffer = [0; MAX_DATA];
    while !over.load(Ordering::Acquire) {
        match socket.read(&mut buffer) {
            Ok(0) => return Ok(()),
            // The other end may be hostile and never take anything.
            Ok(count) => stream.write_all(&buffer[..count], Some(STALLED))?,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            // Without `look` this is a client that has vanished.
            Err(error)
                if look.is_some()
                    && matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(error) => return Err(error),
        }
    }
    Err(ErrorKind::ConnectionAborted.into())
}

fn receive(
    stream: &Stream,
    mut socket: &TcpStream,
    finished: &OnceLock<Instant>,
    half_open: Duration,
) -> io::Result<()> {
    let look = half_open.min(Duration::from_secs(5));
    let expired = || {
        finished
            .get()
            .is_some_and(|at| at.elapsed().min(stream.idle()) >= half_open)
    };
    let mut buffer = [0; MAX_DATA];
    loop {
        match stream.read(&mut buffer, Some(look)) {
            Ok(0) => return Ok(()),
            Ok(count) => socket.write_all(&buffer[..count])?,
            Err(error) if error.kind() == ErrorKind::TimedOut && !expired() => {}
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread::JoinHandle;

    use super::*;
    use crate::simple::egress::{Frame, MAX_STREAMS, WINDOW};

    const SOON: Duration = Duration::from_secs(20);

    /// A pair of connected sockets, in place of the virtio port.
    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let left = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (left, listener.accept().unwrap().0)
    }

    /// The host's end of a link to a running guest, and its port.
    fn linked() -> (Arc<Link>, TcpStream) {
        let (host, guest) = pair();
        let writer = guest.try_clone().unwrap();
        thread::spawn(move || serve(guest, writer));
        let link = Link::new(host.try_clone().unwrap());
        let (running, reader) = (link.clone(), host.try_clone().unwrap());
        thread::spawn(move || running.run(reader, None));
        (link, host)
    }

    /// A client whose connection is carried to `port`.
    fn client(link: &Arc<Link>, port: u16) -> (TcpStream, JoinHandle<()>) {
        let (client, accepted) = pair();
        client.set_read_timeout(Some(SOON)).unwrap();
        let link = link.clone();
        let carried = thread::spawn(move || {
            if let Ok(stream) = open(&link) {
                forward(&stream, &accepted, port);
            }
        });
        (client, carried)
    }

    fn service(serve: impl Fn(TcpStream) + Send + Sync + 'static) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let serve = Arc::new(serve);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let (stream, serve) = (stream.unwrap(), serve.clone());
                thread::spawn(move || serve(stream));
            }
        });
        port
    }

    fn text(mut stream: &TcpStream) -> io::Result<String> {
        let mut text = String::new();
        stream.read_to_string(&mut text).map(|_| text)
    }

    #[test]
    fn a_late_reader_forwards_buffered_bytes_and_clean_eof() {
        for reply in [b"".as_slice(), b"x"] {
            let (mut service, socket) = pair();
            let (mut wire, writer) = pair();
            for end in [&service, &socket, &wire] {
                end.set_read_timeout(Some(SOON)).unwrap();
            }
            let stream = Link::new(writer).open().unwrap();

            // Finish both writes before the reader gets a turn. With an
            // empty reply, peek waits for the second FIN. With a byte, it
            // leaves the reply queued for the reader.
            socket.shutdown(Shutdown::Write).unwrap();
            assert_eq!(text(&service).unwrap(), "");
            service.write_all(reply).unwrap();
            service.shutdown(Shutdown::Write).unwrap();
            assert_eq!(socket.peek(&mut [0]).unwrap(), reply.len());

            send(&stream, &socket, &AtomicBool::new(false), LOOK).unwrap();
            stream.finish();
            let Some(Frame::Open { id }) = Frame::read(&mut wire).unwrap() else {
                panic!("missing open");
            };
            if !reply.is_empty() {
                assert_eq!(
                    Frame::read(&mut wire).unwrap(),
                    Some(Frame::Data {
                        id,
                        bytes: reply.to_vec()
                    })
                );
            }
            assert_eq!(Frame::read(&mut wire).unwrap(), Some(Frame::Finish { id }));
        }
    }

    #[test]
    fn many_clients_reach_the_port_they_ask_for() {
        // Answers only once the client has finished, so each direction ends
        // on its own.
        let port = service(|mut stream| {
            let asked = text(&stream).unwrap();
            stream
                .write_all(asked.repeat(20_000).to_uppercase().as_bytes())
                .unwrap();
        });
        let (link, _host) = linked();
        // More than there are streams: the rest wait their turn.
        let clients: Vec<_> = (0..MAX_STREAMS + 20)
            .map(|at| {
                let (mut client, carried) = client(&link, port);
                thread::spawn(move || {
                    client.write_all(format!("get {at};").as_bytes()).unwrap();
                    client.shutdown(Shutdown::Write).unwrap();
                    let answer = text(&client).unwrap();
                    assert!(answer == format!("GET {at};").repeat(20_000), "{at}");
                    carried.join().unwrap();
                })
            })
            .collect();
        for client in clients {
            client.join().unwrap();
        }
    }

    #[test]
    fn a_port_nobody_serves_closes_the_client_and_nothing_else() {
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let (link, _host) = linked();
        for port in [port, 0] {
            let (client, carried) = client(&link, port);
            // Closed or reset, but with nothing in it.
            assert_eq!(text(&client).unwrap_or_default(), "");
            carried.join().unwrap();
        }
        let port = service(|mut stream| stream.write_all(b"still here").unwrap());
        let (client, _carried) = client(&link, port);
        assert_eq!(text(&client).unwrap(), "still here");
    }

    #[test]
    fn a_stream_that_names_no_port_is_given_up() {
        let (host, guest) = pair();
        let (sender, streams) = mpsc::channel();
        let link = Link::new(guest.try_clone().unwrap());
        thread::spawn(move || {
            let mut accept = |stream| sender.send(stream).unwrap();
            link.run(guest, Some(&mut accept))
        });
        let brief = Duration::from_millis(200);
        let half = Frame::Data {
            id: 1,
            bytes: vec![0],
        };
        for (id, frames, kind) in [
            (1, vec![half], ErrorKind::TimedOut),
            (2, vec![Frame::Finish { id: 2 }], ErrorKind::UnexpectedEof),
        ] {
            Frame::Open { id }.write(&mut &host).unwrap();
            for frame in frames {
                frame.write(&mut &host).unwrap();
            }
            let stream = streams.recv_timeout(SOON).unwrap();
            assert_eq!(connect(&stream, brief).unwrap_err().kind(), kind);
        }
    }

    #[test]
    fn a_closed_link_ends_every_connection() {
        let (arrived, arrivals) = mpsc::channel();
        let port = service(move |stream| {
            arrived.send(()).unwrap();
            assert_eq!(text(&stream).unwrap_or_default(), "");
            arrived.send(()).unwrap();
        });
        let (link, host) = linked();
        let clients: Vec<_> = (0..5).map(|_| client(&link, port)).collect();
        for _ in &clients {
            arrivals.recv_timeout(SOON).unwrap();
        }
        assert_eq!(link.places(), Some(MAX_STREAMS - clients.len()));
        let started = Instant::now();
        host.shutdown(Shutdown::Both).unwrap();
        for (client, carried) in clients {
            assert_eq!(text(&client).unwrap_or_default(), "");
            carried.join().unwrap();
            // The service's end as well.
            arrivals.recv_timeout(SOON).unwrap();
        }
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(open(&link).is_err());
        assert_eq!(link.places(), None);
    }

    /// As on Windows, where a shutdown does not wake the thread that reads.
    #[test]
    fn sending_ends_without_help_from_the_socket() {
        let (link, _host) = linked();
        let stream = open(&link).unwrap();
        let (mut client, accepted) = pair();
        let over = AtomicBool::new(false);
        thread::scope(|scope| {
            let look = Some(Duration::from_millis(50));
            accepted.set_read_timeout(look).unwrap();
            let (stream, accepted, over) = (&stream, &accepted, &over);
            let sending = scope.spawn(move || send(stream, accepted, over, look));
            // Silence alone does not end it.
            thread::sleep(Duration::from_millis(400));
            client.write_all(b"still open").unwrap();
            thread::sleep(Duration::from_millis(400));
            assert!(!sending.is_finished());
            let since = Instant::now();
            over.store(true, Ordering::Release);
            assert!(sending.join().unwrap().is_err());
            assert!(since.elapsed() < Duration::from_secs(5));
        });
    }

    /// Neither a slow client nor a silent one holds up the others.
    #[test]
    fn a_client_that_reads_nothing_delays_nobody() {
        let port = service(|mut stream| {
            let mut kind = [0];
            stream.read_exact(&mut kind).unwrap();
            if kind == *b"e" {
                while stream.write_all(&[0; 4096]).is_ok() {}
            } else {
                stream.write_all(b"quick").unwrap();
            }
        });
        let (link, _host) = linked();
        let (mut stuck, carried) = client(&link, port);
        stuck.write_all(b"e").unwrap();
        stuck.read_exact(&mut vec![0; WINDOW as usize * 2]).unwrap();
        for _ in 0..3 {
            let (mut client, _carried) = client(&link, port);
            client.write_all(b"q").unwrap();
            assert_eq!(text(&client).unwrap(), "quick");
        }
        drop(stuck);
        carried.join().unwrap();
    }

    #[test]
    fn a_half_open_connection_does_not_stay_silent_forever() {
        // The service never answers and ignores that the client has finished.
        let port = service(|stream| {
            let _ = text(&stream);
            thread::sleep(Duration::from_mins(5));
        });
        let (link, _host) = linked();
        let (client, accepted) = pair();
        let (started, limit) = (Instant::now(), Duration::from_secs(1));
        let carried = thread::spawn(move || {
            let stream = open(&link).unwrap();
            stream.write_all(&port.to_be_bytes(), None).unwrap();
            relay(&stream, &accepted, limit);
        });
        // While both directions are open, silence is no reason to end it.
        thread::sleep(2 * limit);
        assert!(!carried.is_finished());
        client.shutdown(Shutdown::Write).unwrap();
        carried.join().unwrap();
        assert!((3..20).contains(&started.elapsed().as_secs()));
    }
}
