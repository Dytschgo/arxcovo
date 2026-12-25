//! The egress transport of simple VM mode: its frames, its flow control and
//! the guest's proxy. TCP stands in for the virtio port.
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use arx_guest::simple::egress::{
    EGRESS_PORT, Frame, Link, MAX_DATA, MAX_STREAMS, PROXY_ADDRESS, PROXY_ENVIRONMENT, Stream,
    WINDOW, forward,
};

const SOON: Option<Duration> = Some(Duration::from_secs(20));
const NOW: Option<Duration> = Some(Duration::from_millis(100));

fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let b = listener.accept().unwrap().0;
    a.set_nodelay(true).unwrap();
    b.set_nodelay(true).unwrap();
    (a, b)
}

/// A host's end of `wire`: the streams it is offered, and how `run` ended.
fn host(wire: &TcpStream) -> (Receiver<Stream>, Receiver<Option<ErrorKind>>) {
    let (offer, offered) = channel();
    let (over, ended) = channel();
    let link = Link::new(wire.try_clone().unwrap());
    let reader = wire.try_clone().unwrap();
    std::thread::spawn(move || {
        let mut accept = |stream| drop(offer.send(stream));
        let result = link.run(reader, Some(&mut accept));
        let _ = over.send(result.err().map(|error| error.kind()));
    });
    (offered, ended)
}

/// Both ends, with the guest's link in hand.
fn linked() -> (std::sync::Arc<Link>, Receiver<Stream>, TcpStream) {
    let (a, b) = pair();
    let guest = Link::new(a.try_clone().unwrap());
    let (reading, reader) = (guest.clone(), a.try_clone().unwrap());
    std::thread::spawn(move || reading.run(reader, None));
    (guest, host(&b).0, a)
}

/// A running proxy, and the host's end of its link.
fn proxy() -> (std::net::SocketAddr, Receiver<Stream>, TcpStream) {
    let (a, b) = pair();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let reader = a.try_clone().unwrap();
    std::thread::spawn(move || forward(&listener, reader, a));
    (address, host(&b).0, b)
}

fn read_all(stream: &Stream) -> Vec<u8> {
    let (mut all, mut buffer) = (Vec::new(), vec![0; 3000]);
    loop {
        match stream.read(&mut buffer, SOON).unwrap() {
            0 => return all,
            count => all.extend(&buffer[..count]),
        }
    }
}

fn noise(length: usize) -> Vec<u8> {
    (0..251_u8)
        .map(|at| at.wrapping_mul(31))
        .cycle()
        .take(length)
        .collect()
}

#[test]
fn frames_have_one_form_and_bounds() {
    let frames = [
        Frame::Open { id: 1 },
        Frame::Data {
            id: u32::MAX,
            bytes: noise(MAX_DATA),
        },
        Frame::Credit { id: 2, bytes: 9 },
        Frame::Finish { id: 3 },
        Frame::Reset { id: 4 },
    ];
    let mut wire = Vec::new();
    for frame in &frames {
        frame.write(&mut wire).unwrap();
    }
    assert_eq!(wire[..8], [1, 0, 0, 0, 1, 0, 0, 2]);
    let mut reader = wire.as_slice();
    for frame in frames {
        assert_eq!(Frame::read(&mut reader).unwrap(), Some(frame));
    }
    assert_eq!(Frame::read(&mut reader).unwrap(), None);

    for bytes in [vec![], noise(MAX_DATA + 1)] {
        assert!(Frame::Data { id: 1, bytes }.write(&mut wire).is_err());
    }
    for bad in [
        &[0, 0, 0, 0, 1, 0, 0][..],
        &[6, 0, 0, 0, 1, 0, 0],
        &[1, 0, 0, 0, 1, 0, 1, 0],
        &[2, 0, 0, 0, 1, 0, 0],
        &[2, 0, 0, 0, 1, 0xff, 0xff],
        &[2, 0, 0, 0, 1, 0, 2, 0],
        &[3, 0, 0, 0, 1, 0, 3, 0, 0, 0],
        &[1, 0, 0],
        b"{\"type\":\"Hello\"}",
    ] {
        assert!(Frame::read(&mut &bad[..]).is_err(), "{bad:?}");
    }
}

#[test]
fn the_proxy_environment_names_the_proxy() {
    assert_eq!(EGRESS_PORT, "org.arxcovo.simple.egress.0");
    for (name, value) in PROXY_ENVIRONMENT {
        if name == "no_proxy" {
            assert_eq!(value, "localhost,127.0.0.1");
        } else {
            assert_eq!(value, format!("http://{PROXY_ADDRESS}"));
        }
    }
}

#[test]
fn a_slow_stream_stops_only_itself() {
    let (guest, offered, _wire) = linked();
    let slow = guest.open().unwrap();
    let slow_host = offered.recv().unwrap();
    // Nobody reads `slow`, so its sender runs out of credit and waits.
    let sent = std::thread::spawn(move || {
        slow_host.write_all(&noise(WINDOW as usize), SOON).unwrap();
        assert_eq!(
            slow_host.write_all(b"x", NOW).unwrap_err().kind(),
            ErrorKind::TimedOut
        );
        slow_host
    });
    let slow_host = sent.join().unwrap();

    let body = noise(5 * WINDOW as usize + 77);
    let transfers: Vec<_> = (0..MAX_STREAMS - 1)
        .map(|_| {
            let (near, far) = (guest.open().unwrap(), offered.recv().unwrap());
            let body = body.clone();
            std::thread::spawn(move || {
                std::thread::scope(|scope| {
                    // Both directions at once.
                    scope.spawn(|| {
                        near.write_all(&body, SOON).unwrap();
                        near.finish();
                    });
                    scope.spawn(|| {
                        far.write_all(&body, SOON).unwrap();
                        far.finish();
                    });
                    scope.spawn(|| assert!(read_all(&far) == body));
                    assert!(read_all(&near) == body);
                });
            })
        })
        .collect();
    for transfer in transfers {
        transfer.join().unwrap();
    }

    // The slow one goes on where it was.
    let reader = std::thread::spawn(move || read_all(&slow));
    slow_host.write_all(b"end", SOON).unwrap();
    slow_host.finish();
    let all = reader.join().unwrap();
    assert_eq!(all.len(), WINDOW as usize + 3);
    assert!(all.ends_with(b"end"));
}

#[test]
fn the_number_of_streams_is_bounded_and_places_are_reused() {
    let (guest, offered, _wire) = linked();
    let mut open: Vec<_> = (0..MAX_STREAMS)
        .map(|_| (guest.open().unwrap(), offered.recv().unwrap()))
        .collect();
    assert!(guest.open().is_err());
    // However a stream ends, both ends free its place in time for the next.
    for round in 0..3000 {
        let (near, far) = open.remove(round % MAX_STREAMS);
        match round % 4 {
            0 => drop(near),
            1 => {
                far.finish();
                assert_eq!(near.read(&mut [0], SOON).unwrap(), 0);
                near.finish();
            }
            2 => {
                near.finish();
                far.finish();
                near.wait_over(SOON);
            }
            _ => {
                drop(far);
                assert_eq!(
                    near.read(&mut [0], SOON).unwrap_err().kind(),
                    ErrorKind::ConnectionReset
                );
            }
        }
        open.push((guest.open().unwrap(), offered.recv().unwrap()));
    }
}

#[test]
fn a_reset_ends_both_directions_and_no_other_stream() {
    let (guest, offered, _wire) = linked();
    let (one, one_host) = (guest.open().unwrap(), offered.recv().unwrap());
    let (two, two_host) = (guest.open().unwrap(), offered.recv().unwrap());
    let waiting = std::thread::spawn(move || one_host.read(&mut [0], SOON).unwrap_err().kind());
    drop(one);
    assert_eq!(waiting.join().unwrap(), ErrorKind::ConnectionReset);
    two.write_all(b"still here", SOON).unwrap();
    two.finish();
    assert_eq!(read_all(&two_host), b"still here");
    // A finished side can still receive.
    two_host.write_all(b"yes", SOON).unwrap();
    two_host.finish();
    assert_eq!(read_all(&two), b"yes");
}

#[test]
fn a_lost_link_ends_every_stream() {
    let (guest, offered, wire) = linked();
    let streams: Vec<_> = (0..5)
        .map(|_| (guest.open().unwrap(), offered.recv().unwrap()))
        .collect();
    let waiting: Vec<_> = streams
        .into_iter()
        .flat_map(|(near, far)| [near, far])
        .map(|stream| std::thread::spawn(move || stream.read(&mut [0], None).is_err()))
        .collect();
    let started = Instant::now();
    wire.shutdown(Shutdown::Both).unwrap();
    assert!(waiting.into_iter().all(|thread| thread.join().unwrap()));
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(guest.open().is_err());
}

#[test]
fn a_violation_ends_the_link() {
    let data = |length| Frame::Data {
        id: 1,
        bytes: noise(length),
    };
    let open = Frame::Open { id: 1 };
    // More than the window, whoever reads.
    let flood = std::iter::repeat_n(data(MAX_DATA), WINDOW as usize / MAX_DATA + 1);
    let cases: [Vec<Frame>; 6] = [
        std::iter::once(open.clone()).chain(flood).collect(),
        vec![open.clone(), open.clone()],
        vec![Frame::Open { id: 0 }],
        vec![open.clone(), Frame::Finish { id: 1 }, data(1)],
        vec![open.clone(), Frame::Credit { id: 1, bytes: 1 }],
        (1..=65).map(|id| Frame::Open { id }).collect(),
    ];
    for frames in cases {
        let (mut wire, far) = pair();
        let (_offered, ended) = host(&far);
        for frame in &frames {
            // The host may already have hung up.
            let _ = frame.write(&mut wire);
        }
        assert_eq!(
            ended.recv_timeout(SOON.unwrap()),
            Ok(Some(ErrorKind::InvalidData)),
            "{:?}",
            frames.last()
        );
    }
    // What concerns no stream, or one just gone, is not a violation.
    let (mut wire, far) = pair();
    let (_offered, ended) = host(&far);
    for frame in [data(9), open, Frame::Reset { id: 1 }, data(9)] {
        frame.write(&mut wire).unwrap();
    }
    drop(wire);
    assert_eq!(ended.recv_timeout(SOON.unwrap()), Ok(None));
}

#[test]
fn the_guest_accepts_no_stream_from_the_host() {
    let (a, mut b) = pair();
    let guest = Link::new(a.try_clone().unwrap());
    Frame::Open { id: 1 }.write(&mut b).unwrap();
    assert_eq!(
        guest.run(a, None).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
}

#[test]
fn the_proxy_carries_connections_both_ways() {
    let (address, offered, _wire) = proxy();
    let clients: Vec<_> = (0..8_u8)
        .map(|at| {
            let client = TcpStream::connect(address).unwrap();
            (at, client, offered.recv_timeout(SOON.unwrap()).unwrap())
        })
        .collect();
    let body = noise(3 * WINDOW as usize);
    for (at, mut client, stream) in clients {
        let mut request = vec![at; 100];
        client.write_all(&request).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        assert_eq!(read_all(&stream), request);
        let body = body.clone();
        let answer = std::thread::spawn({
            let body = body.clone();
            move || {
                stream.write_all(&body, SOON).unwrap();
                stream.finish();
                stream.wait_over(SOON);
            }
        });
        request.clear();
        client.read_to_end(&mut request).unwrap();
        assert!(request == body);
        answer.join().unwrap();
    }
}

#[test]
fn a_client_that_leaves_is_reported_and_a_lost_link_closes_clients() {
    let (address, offered, wire) = proxy();
    let client = TcpStream::connect(address).unwrap();
    let stream = offered.recv_timeout(SOON.unwrap()).unwrap();
    drop(client);
    // It sees the end, and an error once it writes on.
    assert_eq!(stream.read(&mut [0], SOON).unwrap(), 0);
    let gone = loop {
        if let Err(error) = stream.write_all(&[0; 1000], SOON) {
            break error.kind();
        }
    };
    assert_eq!(gone, ErrorKind::ConnectionReset);

    let mut client = TcpStream::connect(address).unwrap();
    let _stream = offered.recv_timeout(SOON.unwrap()).unwrap();
    client.set_read_timeout(SOON).unwrap();
    wire.shutdown(Shutdown::Both).unwrap();
    assert_eq!(client.read(&mut [0]).unwrap_or(0), 0);
}
