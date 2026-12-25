//! Outbound internet of a VM created with `internet: true` (ADR 0105): an
//! HTTP proxy that only the VM can reach, over a virtio port of its own.
//! Nothing here listens on a network socket.
//!
//! The guest is not trusted. It names a destination, and this side looks the
//! name up, refuses it if any of its addresses is not a public one, and
//! connects to exactly the addresses it has checked. Replies say only that a
//! request was refused, never which address or rule was the reason.
use crate::vm::public_egress::FROZEN_DENY;
use anyhow::{Context, Result};
use arx_guest::simple::egress::{LINGER, Link, MAX_DATA, MAX_STREAMS, Stream};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs},
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

const MAX_HEAD: usize = 16 * 1024;
const PORTS: [u16; 2] = [80, 443];
/// Names of private networks. They are refused without a lookup, so the
/// answer cannot tell which of them exist.
const PRIVATE_SUFFIXES: [&str; 10] = [
    "localhost",
    "local",
    "localdomain",
    "internal",
    "intranet",
    "private",
    "corp",
    "home",
    "lan",
    "arpa",
];

/// `2000::/3` is all that is allocated for global unicast. These parts of it
/// are not ordinary public hosts.
const IPV6_DENY: [(Ipv6Addr, u32); 4] = [
    // IETF protocol assignments, with Teredo (2001::/32) and ORCHID.
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    // 6to4 carries an IPv4 address, which may be a private one.
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

fn within_v6(address: Ipv6Addr, network: Ipv6Addr, prefix: u32) -> bool {
    let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
    (address.to_bits() ^ network.to_bits()) & mask == 0
}

/// True only for an address on the public internet. In IPv6 this leaves out
/// everything outside `2000::/3`: loopback, link-local, unique local,
/// multicast, IPv4-mapped and NAT64 addresses.
pub(super) fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => !FROZEN_DENY.iter().any(|network| network.contains(address)),
        IpAddr::V6(address) => {
            within_v6(address, Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3)
                && !IPV6_DENY
                    .iter()
                    .any(|(network, prefix)| within_v6(address, *network, *prefix))
        }
    }
}

/// An address of this host and the length of its network prefix.
pub(super) type Own = (IpAddr, u8);

/// With IPv6 the host and its neighbours at home have public addresses too.
/// A provider gives one home a /48 at most, so that much around each of the
/// host's own addresses counts as home, whatever the interface says.
pub(super) fn is_near((own, prefix): Own, address: IpAddr) -> bool {
    match (own, address) {
        (IpAddr::V4(own), IpAddr::V4(address)) => {
            // A tunnel's /0 says nothing about neighbours.
            let prefix = if prefix == 0 { 32 } else { prefix.min(32) };
            let mask = u32::MAX << (32 - prefix);
            (own.to_bits() ^ address.to_bits()) & mask == 0
        }
        (IpAddr::V6(own), IpAddr::V6(address)) => within_v6(address, own, 48),
        _ => false,
    }
}

/// The host's end of the VM's port. Reading and writing at once, from different
/// threads, must not make either wait for the other.
pub(super) trait Port: Read + Write + Send + Sized + 'static {
    /// The same port once more.
    fn share(&self) -> io::Result<Self>;
    /// End every read and write on it, also those that wait in other threads.
    fn close(&self);
    /// Close it for good, once nobody reads it any more.
    fn retire(self) {
        self.close();
    }
}

/// What the proxy needs from the world outside. Tests put their own in place.
pub(super) trait Outside: Send + Sync {
    /// `name` is a full one, without the final dot.
    fn lookup(&self, name: &str, port: u16) -> io::Result<Vec<SocketAddr>>;
    /// Addresses of this host, never empty on a working one.
    fn own(&self) -> Vec<Own>;
    fn connect(&self, address: SocketAddr, limit: Duration) -> io::Result<TcpStream>;
}

pub(super) struct Internet;

impl Outside for Internet {
    fn lookup(&self, name: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        // Absolute, so the resolver tries no search domain of the home network.
        Ok((format!("{name}."), port).to_socket_addrs()?.collect())
    }

    fn own(&self) -> Vec<Own> {
        let mut own: Vec<Own> = sysinfo::Networks::new_with_refreshed_list()
            .values()
            .flat_map(sysinfo::NetworkData::ip_networks)
            .map(|network| (network.addr, network.prefix))
            .collect();
        // On Windows that list lacks every adapter without a hardware address,
        // such as a VPN's. There an empty name stands for all addresses of
        // this host, but tells no prefixes. Without both, nothing is allowed.
        if cfg!(windows) {
            match ("", 0).to_socket_addrs() {
                Ok(all) if !own.is_empty() => own.extend(all.map(|address| match address.ip() {
                    ip @ IpAddr::V4(_) => (ip, 32),
                    ip @ IpAddr::V6(_) => (ip, 128),
                })),
                _ => own.clear(),
            }
        }
        own
    }

    fn connect(&self, address: SocketAddr, limit: Duration) -> io::Result<TcpStream> {
        TcpStream::connect_timeout(&address, limit)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Refusal {
    /// Not a request this proxy understands.
    Malformed,
    /// A destination this proxy does not serve.
    Blocked,
    /// A request body without a length.
    LengthRequired,
    /// A permitted destination that did not answer.
    Unreachable,
}

impl Refusal {
    pub fn reply(self) -> &'static [u8] {
        match self {
            Self::Malformed => b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n",
            Self::Blocked => b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n",
            Self::LengthRequired => b"HTTP/1.1 411 Length Required\r\nConnection: close\r\n\r\n",
            Self::Unreachable => b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Host {
    Address(IpAddr),
    Name(String),
}

/// A host in the form of RFC 3986, without its port.
fn host(text: &str) -> Result<Host, Refusal> {
    if let Some(address) = text.strip_prefix('[') {
        let address = address.strip_suffix(']').ok_or(Refusal::Malformed)?;
        let address: Ipv6Addr = address.parse().map_err(|_| Refusal::Malformed)?;
        return Ok(Host::Address(address.into()));
    }
    let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
    if let Ok(address) = name.parse::<Ipv4Addr>() {
        return Ok(Host::Address(address.into()));
    }
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    if name.len() > 253 || !name.split('.').all(label) {
        return Err(Refusal::Malformed);
    }
    let private = PRIVATE_SUFFIXES.iter().any(|suffix| {
        name.strip_suffix(suffix)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    });
    // A single label belongs to the local network. A last label that starts
    // with a digit is an address in one of its odd spellings, such as 127.1.
    let last = name.rsplit_once('.').map(|(_, last)| last);
    if private || last.is_none_or(|last| last.starts_with(|c: char| c.is_ascii_digit())) {
        return Err(Refusal::Blocked);
    }
    Ok(Host::Name(name))
}

/// `host:port`, or `host` alone if there is a default.
fn authority(text: &str, default: Option<u16>) -> Result<(Host, u16), Refusal> {
    // Never a user name in front of the host.
    if text.contains('@') {
        return Err(Refusal::Blocked);
    }
    let (name, port) = match text.rsplit_once(':') {
        Some((name, port)) if !port.contains(']') => {
            let digits = (1..=5).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit());
            let port = port.parse().ok().filter(|_| digits);
            (name, port.ok_or(Refusal::Malformed)?)
        }
        _ => (text, default.ok_or(Refusal::Malformed)?),
    };
    let host = host(name)?;
    if !PORTS.contains(&port) {
        return Err(Refusal::Blocked);
    }
    Ok((host, port))
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Kind {
    /// `CONNECT`: bytes pass unseen, both ways.
    Tunnel,
    /// One plain HTTP request: what to send as its head, and the length of
    /// its body.
    Request { head: Vec<u8>, body: u64 },
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Request {
    pub host: Host,
    pub port: u16,
    pub kind: Kind,
}

/// `head` is everything before the empty line.
pub(super) fn parse(head: &[u8]) -> Result<Request, Refusal> {
    let malformed = Refusal::Malformed;
    let head = std::str::from_utf8(head).map_err(|_| malformed)?;
    let mut lines = head.split("\r\n");
    let mut words = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err(malformed);
    };
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || target.is_empty()
        || !target.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(malformed);
    }
    let headers = lines.map(header).collect::<Result<Vec<_>, _>>()?;

    if method == "CONNECT" {
        let (host, port) = authority(target, None)?;
        let kind = Kind::Tunnel;
        return Ok(Request { host, port, kind });
    }
    if !matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS"
    ) {
        return Err(malformed);
    }
    let rest = target
        .split_at_checked(7)
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("http://"))
        .ok_or(malformed)?
        .1;
    if rest.contains('#') {
        return Err(malformed);
    }
    let (place, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let (host, port) = authority(place, Some(80))?;
    let slash = if path.starts_with('/') { "" } else { "/" };
    let mut head = format!("{method} {slash}{path} {version}\r\nHost: {place}\r\n");
    let body = forwarded(&headers, &mut head)?;
    head.push_str("Connection: close\r\n\r\n");
    let head = head.into_bytes();
    let kind = Kind::Request { head, body };
    Ok(Request { host, port, kind })
}

fn header(line: &str) -> Result<(&str, &str), Refusal> {
    let (name, value) = line.split_once(':').ok_or(Refusal::Malformed)?;
    let token = |byte: u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
    // This also refuses a folded line and a space before the colon.
    if name.is_empty()
        || !name.bytes().all(token)
        || value.chars().any(|c| c.is_control() && c != '\t')
    {
        return Err(Refusal::Malformed);
    }
    Ok((name, value.trim_matches([' ', '\t'])))
}

/// Append what the server may see to `head` and return the body's length.
/// There is one request per connection, so nothing about the connection to
/// the proxy itself is passed on.
fn forwarded(headers: &[(&str, &str)], head: &mut String) -> Result<u64, Refusal> {
    let is = |name: &str, other: &str| name.eq_ignore_ascii_case(other);
    let named: Vec<&str> = headers
        .iter()
        .filter(|(name, _)| is(name, "connection"))
        .flat_map(|(_, value)| value.split(',').map(str::trim))
        .collect();
    let mut body = None;
    for (name, value) in headers {
        let hop = ["connection", "keep-alive", "te", "upgrade"]
            .iter()
            .any(|hop| is(name, hop))
            || name
                .get(..6)
                .is_some_and(|start| start.eq_ignore_ascii_case("proxy-"));
        if is(name, "transfer-encoding") {
            return Err(Refusal::LengthRequired);
        }
        if is(name, "content-length") {
            let digits = !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit());
            let length = value.parse().ok().filter(|_| digits && body.is_none());
            body = Some(length.ok_or(Refusal::Malformed)?);
        } else if hop || is(name, "host") || named.iter().any(|other| is(name, other)) {
            // The request line alone says which host is meant.
            continue;
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    Ok(body.unwrap_or(0))
}

/// The bytes before the empty line, and those that came with them after it.
struct Received {
    head: Vec<u8>,
    rest: Vec<u8>,
}

#[derive(Clone)]
pub(super) struct Proxy {
    pub outside: Arc<dyn Outside>,
    /// For the whole request head.
    pub head: Duration,
    /// For all connection attempts of one request together.
    pub connect: Duration,
    /// Without a byte in either direction.
    pub idle: Duration,
}

/// Make the last close of `server` a reset.
#[cfg(not(windows))]
fn abort_on_close(server: &TcpStream) -> io::Result<()> {
    Ok(rustix::net::sockopt::set_socket_linger(
        server,
        Some(Duration::ZERO),
    )?)
}

/// Make the last close of `server` a reset. The option belongs to the
/// connection, so setting it through a second handle is enough.
#[cfg(windows)]
fn abort_on_close(server: &TcpStream) -> io::Result<()> {
    tokio::net::TcpSocket::from_std_stream(server.try_clone()?).set_linger(Some(Duration::ZERO))
}

/// End both connections, and with them every read and write on them.
fn hang_up(stream: &Stream, server: &TcpStream, whole: bool) {
    if !whole {
        stream.reset();
        // Close with a reset. Otherwise a server that is still sending may
        // wait a minute for a window that never opens again.
        let _ = abort_on_close(server);
    }
    let _ = server.shutdown(Shutdown::Both);
}

impl Proxy {
    fn internet() -> Self {
        Self {
            outside: Arc::new(Internet),
            head: Duration::from_secs(15),
            connect: Duration::from_secs(15),
            idle: Duration::from_mins(2),
        }
    }

    /// Where the request may go: every address of its host, all of them
    /// checked. One that is not allowed refuses the request, so a name cannot
    /// hide it behind a public one.
    pub fn permitted(&self, host: &Host, port: u16) -> Result<Vec<SocketAddr>, Refusal> {
        let addresses = match host {
            Host::Address(address) => vec![SocketAddr::new(*address, port)],
            Host::Name(name) => self
                .outside
                .lookup(name, port)
                .map_err(|_| Refusal::Unreachable)?,
        };
        let own = self.outside.own();
        let allowed = |address: &SocketAddr| {
            address.port() == port
                && is_public(address.ip())
                && !own.iter().any(|own| is_near(*own, address.ip()))
        };
        if own.is_empty() || !addresses.iter().all(allowed) {
            return Err(Refusal::Blocked);
        }
        Ok(addresses)
    }

    fn connect(&self, addresses: &[SocketAddr]) -> Result<TcpStream, Refusal> {
        let deadline = Instant::now() + self.connect;
        for (at, address) in addresses.iter().enumerate() {
            // An address that does not answer leaves time for the others.
            let left = u32::try_from(addresses.len() - at).unwrap_or(u32::MAX);
            let limit = deadline.saturating_duration_since(Instant::now()) / left;
            if limit.is_zero() {
                break;
            }
            if let Ok(server) = self.outside.connect(*address, limit) {
                return Ok(server);
            }
        }
        Err(Refusal::Unreachable)
    }

    fn head(&self, stream: &Stream) -> io::Result<Result<Received, Refusal>> {
        let deadline = Instant::now() + self.head;
        let mut head = Vec::new();
        let mut buffer = [0; 4096];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let count = match stream.read(&mut buffer, Some(left)) {
                Ok(0) => return Ok(Err(Refusal::Malformed)),
                Ok(count) => count,
                Err(error) if error.kind() == ErrorKind::TimedOut => {
                    return Ok(Err(Refusal::Malformed));
                }
                Err(error) => return Err(error),
            };
            // The empty line may have begun with the previous bytes.
            let from = head.len().saturating_sub(3);
            head.extend(&buffer[..count]);
            if let Some(end) = head[from..].windows(4).position(|four| four == b"\r\n\r\n") {
                let rest = head.split_off(from + end + 4);
                head.truncate(from + end);
                if head.len() <= MAX_HEAD {
                    return Ok(Ok(Received { head, rest }));
                }
            }
            if head.len() > MAX_HEAD {
                return Ok(Err(Refusal::Malformed));
            }
        }
    }

    /// Serve one connection from the VM to its end.
    fn serve(&self, stream: &Stream) -> io::Result<()> {
        let accepted = self.head(stream)?.and_then(|Received { head, rest }| {
            let request = parse(&head)?;
            let addresses = self.permitted(&request.host, request.port)?;
            Ok((self.connect(&addresses)?, request.kind, rest))
        });
        match accepted {
            Ok((server, kind, rest)) => self.relay(stream, &server, kind, &rest),
            Err(refusal) => {
                stream.write_all(refusal.reply(), Some(self.idle))?;
                stream.finish();
                // Let the reply arrive before the connection closes.
                let deadline = Instant::now() + LINGER;
                let mut buffer = [0; 4096];
                loop {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if stream.read(&mut buffer, Some(left))? == 0 || left.is_zero() {
                        return Ok(());
                    }
                }
            }
        }
    }

    fn relay(
        &self,
        stream: &Stream,
        mut server: &TcpStream,
        kind: Kind,
        rest: &[u8],
    ) -> io::Result<()> {
        server.set_nodelay(true)?;
        server.set_write_timeout(Some(self.idle))?;
        // How much more of the VM's bytes the server gets.
        let left = match kind {
            Kind::Tunnel => {
                let reply = b"HTTP/1.1 200 Connection Established\r\n\r\n";
                stream.write_all(reply, Some(self.idle))?;
                None
            }
            Kind::Request { head, body } => {
                server.write_all(&head)?;
                Some(body)
            }
        };
        thread::scope(|scope| {
            thread::Builder::new()
                .name("simple-vm-upload".into())
                .spawn_scoped(scope, || {
                    // After it, the server's bytes may still be on their way.
                    let whole =
                        self.upload(stream, server, rest, left).is_ok() && stream.wait_over(None);
                    // Wakes the download below, if it still waits.
                    hang_up(stream, server, whole);
                })?;
            let result = self.download(stream, server);
            let whole = result.is_ok() && {
                stream.finish();
                // The VM's last bytes may still be on their way.
                stream.wait_over(Some(LINGER))
            };
            // Wakes the upload above, if it is not done by now.
            hang_up(stream, server, whole);
            result
        })
    }

    /// How much longer the stream may stay silent, or `None`.
    fn patience(&self, stream: &Stream) -> Option<Duration> {
        self.idle
            .checked_sub(stream.idle())
            .filter(|left| !left.is_zero())
    }

    fn upload(
        &self,
        stream: &Stream,
        mut server: &TcpStream,
        rest: &[u8],
        mut left: Option<u64>,
    ) -> io::Result<()> {
        let tunnel = left.is_none();
        let mut wanted = true;
        let mut pass = |bytes: &[u8]| {
            // After a request's body the VM's bytes have no meaning, so a
            // second request can never reach this server.
            let count = left.map_or(bytes.len(), |left| {
                bytes.len().min(usize::try_from(left).unwrap_or(usize::MAX))
            });
            left = left.map(|left| left - count as u64);
            // A server may stop reading early and still answer.
            wanted = wanted && server.write_all(&bytes[..count]).is_ok();
        };
        pass(rest);
        let mut buffer = [0; MAX_DATA];
        while let Some(limit) = self.patience(stream) {
            match stream.read(&mut buffer, Some(limit)) {
                Ok(0) => {
                    if tunnel {
                        let _ = server.shutdown(Shutdown::Write);
                    }
                    return Ok(());
                }
                Ok(count) => pass(&buffer[..count]),
                Err(error) if error.kind() == ErrorKind::TimedOut => {}
                Err(error) => return Err(error),
            }
        }
        Err(ErrorKind::TimedOut.into())
    }

    fn download(&self, stream: &Stream, mut server: &TcpStream) -> io::Result<()> {
        let mut buffer = [0; MAX_DATA];
        while let Some(limit) = self.patience(stream) {
            server.set_read_timeout(Some(limit))?;
            match server.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(count) => stream.write_all(&buffer[..count], Some(self.idle))?,
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        Err(ErrorKind::TimedOut.into())
    }

    /// Serve the VM behind `port` until the port closes, which happens at the
    /// latest when its machine is gone. That ends all connections; nobody has
    /// to wait for it.
    pub fn attach(self, port: impl Port) -> Result<()> {
        let link = Link::new(port.share()?);
        let reader = port.share()?;
        // To refuse a stream is to write to the port, which can wait for the
        // VM. The thread that reads the port must not: QEMU on Windows reads
        // nothing while it waits to be read, so both would wait forever.
        let (opened, streams) = mpsc::sync_channel(2 * MAX_STREAMS);
        thread::Builder::new()
            .name("simple-vm-accept".into())
            .spawn(move || self.accept(&streams))
            .context("cannot start the VM's proxy")?;
        thread::Builder::new()
            .name("simple-vm-egress".into())
            .spawn(move || {
                let mut accept = |stream: Stream| {
                    let waiting = opened.try_send(stream);
                    // Only a VM that opens streams without end but reads no
                    // answer gets here. Now dropping the stream cannot wait.
                    if waiting.is_err() {
                        port.close();
                    }
                    drop(waiting);
                };
                let ended = link.run(reader, Some(&mut accept));
                // Any other error only means that the machine is gone.
                if ended.is_err_and(|error| error.kind() == ErrorKind::InvalidData) {
                    eprintln!("arxd: simple VM egress ended: the guest broke its protocol");
                }
                // Let the guest see that nobody listens any more.
                port.retire();
            })
            .context("cannot start the VM's proxy")?;
        Ok(())
    }

    /// Serve each stream in a thread of its own.
    fn accept(&self, streams: &mpsc::Receiver<Stream>) {
        // One per thread. A thread can outlive its stream, but not by much
        // more than a lookup and a connection attempt.
        let threads = Arc::new(());
        for stream in streams {
            if Arc::strong_count(&threads) > 2 * MAX_STREAMS {
                continue;
            }
            let (proxy, place) = (self.clone(), threads.clone());
            // Without a thread the stream is dropped, which resets it.
            let _ = thread::Builder::new()
                .name("simple-vm-stream".into())
                .spawn(move || {
                    let _ = proxy.serve(&stream);
                    drop(place);
                });
        }
    }
}

/// Give the VM behind `port` its way to the internet.
pub(super) fn attach(port: impl Port) -> Result<()> {
    Proxy::internet().attach(port)
}
