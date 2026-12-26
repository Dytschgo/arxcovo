//! The owner's health check of the static VM (ADR 0105): one HTTP GET to one
//! of its forwarded ports. It goes through the VM's own link for inbound
//! connections, so this host opens and listens on nothing for it.
//!
//! Only a validated numeric HTTP status can leave this module.
use super::{config::HealthCheck, host::Refused};
use arx_guest::simple::egress::{Link, Stream};
use std::{
    io,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

/// For everything, from finding a place on the link to the end of the line.
const BUDGET: Duration = Duration::from_secs(5);
/// For a check that has its answer to give up its place on the link. Nearly
/// always it does so at once, and then the next check finds everything free.
const SETTLE: Duration = Duration::from_millis(500);
/// With its line end.
const MAX_STATUS_LINE: usize = 1024;

const BUSY: &str = "another health check is still running; try again";
const FULL: &str = "the static VM has too many connections for a health check; try again";
const GONE: &str = "the static VM's connection is gone, so its health is unknown";

/// For one run of the VM. It does not keep that run's link alive.
#[derive(Clone)]
pub(super) struct Health {
    link: Weak<Link>,
    busy: Arc<AtomicBool>,
}

/// The one check at a time that a run of the VM can have.
struct Turn(Arc<AtomicBool>);

impl Drop for Turn {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Health {
    pub fn new(link: Weak<Link>) -> Self {
        Self {
            link,
            busy: Arc::default(),
        }
    }

    /// The service's status code, or None if there was no valid response
    /// in time. A refused check says nothing about the service.
    pub fn check(&self, config: &HealthCheck) -> Result<Option<u16>, Refused> {
        self.check_within(config, BUDGET)
    }

    fn check_within(&self, config: &HealthCheck, budget: Duration) -> Result<Option<u16>, Refused> {
        let deadline = Instant::now() + budget;
        if self.busy.swap(true, Ordering::AcqRel) {
            return Err(BUSY.into());
        }
        let turn = Turn(self.busy.clone());
        let link = self.link.upgrade().ok_or(GONE)?;
        let request = request(config);
        let (sender, answer) = mpsc::channel();
        // Writing to the link has no limit of its own: it waits for as long as
        // the VM reads nothing. So a thread does it, and keeps its turn until
        // it is done. The end of the link ends it at the latest.
        thread::Builder::new()
            .name("simple-vm-health".into())
            .spawn(move || {
                let stream = open(&link);
                let result = match &stream {
                    Ok(stream) if Instant::now() < deadline => {
                        Ok(ask(stream, &request, deadline).unwrap_or(None))
                    }
                    Ok(_) => Ok(None),
                    Err(reason) => Err(*reason),
                };
                let _ = sender.send(result);
                // This resets the stream, which is one more write.
                drop(stream);
                drop(turn);
                drop(sender);
            })
            .map_err(|_| Refused("no thread for a health check".into()))?;
        let result = answer.recv_timeout(left(deadline)).unwrap_or(Ok(None));
        // A late response cannot grant a second settling period.
        let settled = Instant::now().min(deadline) + SETTLE;
        while answer.recv_timeout(left(settled)).is_ok() {}
        let code = result?;
        // A link that has failed looks like a service that hangs up.
        if self.link.upgrade().and_then(|link| link.places()).is_none() {
            return Err(GONE.into());
        }
        Ok(code)
    }
}

fn left(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// Never waits for a place, and leaves the last one to a client.
fn open(link: &Arc<Link>) -> Result<Stream, &'static str> {
    match link.places() {
        None => Err(GONE),
        Some(0..=1) => Err(FULL),
        Some(_) => link.open_reserving(1).map_err(|_| match link.places() {
            None => GONE,
            Some(_) => FULL,
        }),
    }
}

/// The port for the guest's end of the link, and the request for the service.
fn request(HealthCheck { guest_port, path }: &HealthCheck) -> Vec<u8> {
    let mut request = guest_port.to_be_bytes().to_vec();
    request.extend(
        format!(
            "GET {path} HTTP/1.1\r\nHost: localhost:{guest_port}\r\nUser-Agent: arxd\r\nConnection: close\r\n\r\n"
        )
        .bytes(),
    );
    request
}

/// Reads no further than the status line needs, and at most its limit.
fn ask(stream: &Stream, request: &[u8], deadline: Instant) -> io::Result<Option<u16>> {
    stream.write_all(request, Some(left(deadline)))?;
    let mut line = [0; MAX_STATUS_LINE];
    let mut have = 0;
    while have < line.len() {
        let count = stream.read(&mut line[have..], Some(left(deadline)))?;
        if count == 0 {
            break;
        }
        let end = have + count;
        if let Some(at) = line[have..end].iter().position(|byte| *byte == b'\n') {
            return Ok(status_code(&line[..=have + at]));
        }
        have = end;
    }
    Ok(None)
}

/// Parse one complete HTTP/1.0 or HTTP/1.1 status line. Discard the reason.
fn status_code(line: &[u8]) -> Option<u16> {
    let rest = line.strip_prefix(b"HTTP/1.")?.strip_suffix(b"\r\n")?;
    let [
        b'0' | b'1',
        b' ',
        a @ b'1'..=b'5',
        b @ b'0'..=b'9',
        c @ b'0'..=b'9',
        b' ',
        reason @ ..,
    ] = rest
    else {
        return None;
    };
    if reason
        .iter()
        .any(|byte| *byte != b'\t' && byte.is_ascii_control())
    {
        return None;
    }
    Some(u16::from(*a - b'0') * 100 + u16::from(*b - b'0') * 10 + u16::from(*c - b'0'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arx_guest::simple::egress::{Frame, MAX_STREAMS};
    use std::{
        io::Write,
        net::{Shutdown, TcpListener, TcpStream},
    };

    const SOON: Duration = Duration::from_secs(20);
    const BRIEF: Duration = Duration::from_millis(200);

    fn config() -> HealthCheck {
        HealthCheck {
            guest_port: 0x1234,
            path: "/healthz".into(),
        }
    }

    fn refused(reason: &str) -> Result<Option<u16>, Refused> {
        Err(reason.into())
    }

    #[test]
    fn only_a_strict_status_line_yields_a_code() {
        for line in [
            "HTTP/1.1 200 OK\r\n",
            "HTTP/1.0 200 OK\r\n",
            "HTTP/1.1 204 \r\n",
            "HTTP/1.1 299 any\tr\u{e9}ason\r\n",
        ] {
            assert!(
                matches!(status_code(line.as_bytes()), Some(200..=299)),
                "{line:?}"
            );
        }
        for (line, code) in [
            ("HTTP/1.1 100 Continue\r\n", 100),
            ("HTTP/1.1 301 Moved Permanently\r\n", 301),
            ("HTTP/1.1 404 Not Found\r\n", 404),
            ("HTTP/1.1 503 200 OK\r\n", 503),
            ("HTTP/1.0 599 \r\n", 599),
        ] {
            assert_eq!(status_code(line.as_bytes()), Some(code));
        }
        for line in [
            "",
            "\r\n",
            "HTTP/1.1 099 \r\n",
            "HTTP/1.1 600 \r\n",
            "HTTP/1.1 200\r\n",
            "HTTP/1.1 200 OK\n",
            "HTTP/1.1 200 OK",
            "HTTP/1.1 200 O\rK\r\n",
            "HTTP/1.1 200 O\0K\r\n",
            "HTTP/1.1  200 OK\r\n",
            "HTTP/1.1\t200 OK\r\n",
            "HTTP/1.1 20 OK\r\n",
            "HTTP/1.1 2000 OK\r\n",
            "HTTP/1.1 +20 OK\r\n",
            "HTTP/1.2 200 OK\r\n",
            "HTTP/2 200 OK\r\n",
            "HTTP/11 200 OK\r\n",
            "http/1.1 200 OK\r\n",
            " HTTP/1.1 200 OK\r\n",
            "ICY 200 OK\r\n",
        ] {
            assert_eq!(status_code(line.as_bytes()), None, "{line:?}");
        }
    }

    /// The host's link, and the guest's end of it.
    fn linked() -> (Arc<Link>, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let guest = listener.accept().unwrap().0;
        guest.set_read_timeout(Some(SOON)).unwrap();
        let link = Link::new(host.try_clone().unwrap());
        let running = link.clone();
        thread::spawn(move || running.run(host, None));
        (link, guest)
    }

    /// The bytes of the only data frame, after the one that opens its stream.
    fn asked(guest: &mut TcpStream) -> (u32, Vec<u8>) {
        let Some(Frame::Open { id }) = Frame::read(guest).unwrap() else {
            panic!("no stream was opened");
        };
        let Some(Frame::Data { id: same, bytes }) = Frame::read(guest).unwrap() else {
            panic!("nothing was asked");
        };
        assert_eq!(id, same);
        (id, bytes)
    }

    /// Answer with `parts`, one frame each.
    fn answered(parts: &[&[u8]]) -> Result<Option<u16>, Refused> {
        let (link, mut guest) = linked();
        let health = Health::new(Arc::downgrade(&link));
        thread::scope(|scope| {
            let check = scope.spawn(|| health.check_within(&config(), SOON));
            let (id, _) = asked(&mut guest);
            for part in parts {
                let bytes = part.to_vec();
                Frame::Data { id, bytes }.write(&mut guest).unwrap();
            }
            // The service's connection stays open, and still the check ends.
            assert_eq!(Frame::read(&mut guest).unwrap(), Some(Frame::Reset { id }));
            check.join().unwrap()
        })
    }

    #[test]
    fn the_request_names_the_port_first_and_is_a_single_get() {
        let (link, mut guest) = linked();
        let health = Health::new(Arc::downgrade(&link));
        thread::scope(|scope| {
            let check = scope.spawn(|| health.check_within(&config(), SOON));
            let (id, bytes) = asked(&mut guest);
            let expected = "\u{12}\u{34}GET /healthz HTTP/1.1\r\nHost: localhost:4660\r\nUser-Agent: arxd\r\nConnection: close\r\n\r\n";
            assert_eq!(String::from_utf8(bytes).unwrap(), expected);
            Frame::Finish { id }.write(&mut guest).unwrap();
            assert_eq!(check.join().unwrap(), Ok(None));
        });
    }

    #[test]
    fn a_status_line_may_come_in_parts_but_not_beyond_its_limit() {
        assert_eq!(answered(&[b"HTTP/1.1 200 OK\r\nmore"]), Ok(Some(200)));
        assert_eq!(
            answered(&[b"HT", b"TP/1.1 20", b"0 OK\r", b"\n"]),
            Ok(Some(200))
        );
        let line = |length: usize| {
            let mut line = b"HTTP/1.1 200 ".to_vec();
            line.resize(length - 2, b'x');
            line.extend(b"\r\n");
            line
        };
        assert_eq!(answered(&[&line(MAX_STATUS_LINE)]), Ok(Some(200)));
        assert_eq!(answered(&[&line(MAX_STATUS_LINE + 1)]), Ok(None));
        assert_eq!(answered(&[&[b'x'; 16 * 1024]]), Ok(None));
    }

    #[test]
    fn a_service_that_sends_bytes_slowly_gets_no_extra_time() {
        let (link, mut guest) = linked();
        let health = Health::new(Arc::downgrade(&link));
        let since = Instant::now();
        thread::scope(|scope| {
            let check = scope.spawn(|| health.check_within(&config(), 5 * BRIEF));
            let (id, _) = asked(&mut guest);
            while !check.is_finished() {
                let bytes = vec![b'H'];
                Frame::Data { id, bytes }.write(&mut guest).unwrap();
                thread::sleep(BRIEF / 4);
            }
            assert_eq!(check.join().unwrap(), Ok(None));
        });
        assert!(since.elapsed() >= 5 * BRIEF && since.elapsed() < SOON);
    }

    #[test]
    fn a_link_that_fails_says_nothing_about_the_service() {
        let (link, mut guest) = linked();
        let health = Health::new(Arc::downgrade(&link));
        thread::scope(|scope| {
            let check = scope.spawn(|| health.check_within(&config(), SOON));
            asked(&mut guest);
            guest.shutdown(Shutdown::Both).unwrap();
            assert_eq!(check.join().unwrap(), refused(GONE));
        });
        assert_eq!(health.check(&config()), refused(GONE));
        drop(link);
        assert_eq!(health.check(&config()), refused(GONE));

        // The same if the guest breaks the protocol, whatever it says next.
        let (link, mut guest) = linked();
        let health = Health::new(Arc::downgrade(&link));
        thread::scope(|scope| {
            let check = scope.spawn(|| health.check_within(&config(), SOON));
            let (id, _) = asked(&mut guest);
            // No frame is of this kind.
            guest.write_all(&[9; 7]).unwrap();
            let bytes = b"HTTP/1.1 200 OK\r\n".to_vec();
            let _ = Frame::Data { id, bytes }.write(&mut guest);
            assert_eq!(check.join().unwrap(), refused(GONE));
        });
    }

    /// Wait until `link` has this many places again.
    fn settled(link: &Link, places: usize) {
        let since = Instant::now();
        while link.places() != Some(places) {
            assert!(since.elapsed() < SOON);
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// A port of a VM that reads nothing until the other end is dropped.
    struct Stuck(mpsc::Receiver<()>);

    impl Write for Stuck {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let _ = self.0.recv();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_vm_that_reads_nothing_holds_up_one_check_and_no_caller() {
        let (hold, receiver) = mpsc::channel();
        let link = Link::new(Stuck(receiver));
        let health = Health::new(Arc::downgrade(&link));
        let since = Instant::now();
        assert_eq!(health.check_within(&config(), BRIEF), Ok(None));
        for _ in 0..10 {
            assert_eq!(health.check(&config()), refused(BUSY));
        }
        assert!(since.elapsed() < SOON);
        drop(hold);
        // The first one ends now, and leaves neither its turn nor its place.
        while health.check_within(&config(), BRIEF) == refused(BUSY) {
            assert!(since.elapsed() < SOON);
            thread::sleep(Duration::from_millis(5));
        }
        settled(&link, MAX_STREAMS);
    }

    #[test]
    fn a_check_leaves_the_last_place_to_a_client() {
        let link = Link::new(io::sink());
        let health = Health::new(Arc::downgrade(&link));
        let mut clients: Vec<_> = (1..MAX_STREAMS).map(|_| link.open().unwrap()).collect();
        assert_eq!(link.places(), Some(1));
        assert!(link.open_reserving(1).is_err());
        assert_eq!(link.places(), Some(1));
        assert_eq!(health.check(&config()), refused(FULL));
        clients.push(link.open().unwrap());
        assert_eq!(health.check(&config()), refused(FULL));
        clients.truncate(MAX_STREAMS - 2);
        assert_eq!(health.check_within(&config(), BRIEF), Ok(None));
        settled(&link, 2);
        // A closed link is not a full one.
        link.run(io::empty(), None).unwrap();
        assert_eq!(health.check(&config()), refused(GONE));
    }
}
