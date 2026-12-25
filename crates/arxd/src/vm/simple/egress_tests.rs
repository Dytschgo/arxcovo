//! The outbound proxy: which destinations it refuses, what it forwards, and
//! how its connections end. No test here leaves this machine.
use super::egress::{
    Host, Internet, Kind, Outside, Own, Port, Proxy, Refusal, Request, is_near, is_public, parse,
};
#[cfg(windows)]
use super::launcher::pair;
use arx_guest::simple::egress::Frame;
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{Arc, Mutex, mpsc},
    thread::JoinHandle,
    time::{Duration, Instant},
};

#[cfg(unix)]
fn pair() -> (std::os::unix::net::UnixStream, impl Port) {
    std::os::unix::net::UnixStream::pair().unwrap()
}

const FORBIDDEN: &str = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n";
const BAD: &str = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
const GATEWAY: &str = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
const PUBLIC: &str = "1.1.1.1";
const HOME: &str = "2a02:1234:5678:9a00::10";

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn only_public_addresses_pass() {
    for public in [
        "1.1.1.1",
        "8.8.8.8",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.1",
        "169.253.255.255",
        "172.15.255.255",
        "172.32.0.0",
        "192.167.255.255",
        "192.169.0.0",
        "223.255.255.255",
        "2606:4700::1111",
        "2001:4860:4860::8888",
        "2001:200::1",
        "2a00:1450:4001::1",
        "2003::1",
    ] {
        assert!(is_public(ip(public)), "{public}");
    }
    for private in [
        "0.0.0.0",
        "0.1.2.3",
        "10.0.0.1",
        "10.255.255.255",
        "100.64.0.1",
        "100.100.100.100",
        "100.127.255.255",
        "127.0.0.1",
        "127.255.255.254",
        "169.254.169.254",
        "172.16.0.1",
        "172.31.255.255",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.0.1",
        "192.168.1.1",
        "192.168.255.255",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.251",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::127.0.0.1",
        "::ffff:127.0.0.1",
        "::ffff:192.168.1.1",
        "::ffff:1.1.1.1",
        "64:ff9b::1",
        "64:ff9b::c0a8:101",
        "64:ff9b:1::1",
        "100::1",
        "1fff:ffff::1",
        "2001::1",
        "2001:0:4136:e378::1",
        "2001:20::1",
        "2001:db8::1",
        "2002::1",
        "2002:c0a8:101::1",
        "3fff::1",
        "4000::1",
        "5f00::1",
        "fc00::1",
        "fd7a:115c:a1e0::1",
        "fe80::1",
        "fec0::1",
        "ff02::1",
        "ffff::1",
    ] {
        assert!(!is_public(ip(private)), "{private}");
    }
}

/// At home every device has a public IPv6 address, and a rented server has a
/// public IPv4 one.
#[test]
fn the_hosts_own_networks_are_never_public() {
    let near = |own: &str, prefix, address: &str| is_near((ip(own), prefix), ip(address));
    for prefix in [48, 56, 64, 128] {
        assert!(near(HOME, prefix, HOME));
        assert!(near(HOME, prefix, "2a02:1234:5678:9a00::20"));
        assert!(near(HOME, prefix, "2a02:1234:5678:1::1"));
        assert!(!near(HOME, prefix, "2a02:1234:5679::1"));
    }
    assert!(near("5.9.1.2", 24, "5.9.1.200"));
    assert!(!near("5.9.1.2", 24, "5.9.2.1"));
    for prefix in [0, 32, 200] {
        assert!(near("5.9.1.2", prefix, "5.9.1.2"));
        assert!(!near("5.9.1.2", prefix, "5.9.1.3"));
    }
    assert!(!near("5.9.1.2", 24, HOME) && !near(HOME, 64, "5.9.1.2"));
}

#[test]
fn the_real_source_knows_this_machine() {
    let own = Internet.own();
    assert!(!own.is_empty());
    #[cfg(unix)]
    assert!(own.contains(&(ip("127.0.0.1"), 8)), "{}", own.len());
    // Windows does not list loopback, which is never public anyway. Whatever
    // address this host would use towards the internet must be there. That is
    // a look at the routes; nothing is sent.
    for (any, public) in [("0.0.0.0", PUBLIC), ("::", "2606:4700::1111")] {
        let Ok(socket) = UdpSocket::bind((ip(any), 0)) else {
            continue;
        };
        if socket.connect((ip(public), 443)).is_ok() {
            let used = socket.local_addr().unwrap().ip();
            // Not printed: a log is no place for it.
            assert!(own.iter().any(|(own, _)| *own == used));
            assert!(own.iter().any(|own| is_near(*own, used)));
        }
    }
}

/// An outside world with a few names, whose only server is `server`.
struct Fake {
    server: Option<SocketAddr>,
    own: Vec<Own>,
    lookups: Mutex<Vec<String>>,
    connected: Mutex<Vec<SocketAddr>>,
}

impl Outside for Fake {
    fn lookup(&self, name: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        self.lookups.lock().unwrap().push(name.into());
        let addresses: &[&str] = match name {
            "public.example" => &[PUBLIC, "2606:4700::1111"],
            "rebind.example" => &["192.168.1.1"],
            "mixed.example" => &[PUBLIC, "10.0.0.1"],
            "mixed6.example" => &["fd00::1", PUBLIC],
            "mapped.example" => &["::ffff:127.0.0.1"],
            "nas.example" => &["2a02:1234:5678:9a00::20"],
            "dead.example" => &["8.8.8.8", "8.8.4.4"],
            _ => return Err(ErrorKind::NotFound.into()),
        };
        Ok(addresses
            .iter()
            .map(|address| SocketAddr::new(ip(address), port))
            .collect())
    }

    fn own(&self) -> Vec<Own> {
        self.own.clone()
    }

    fn connect(&self, address: SocketAddr, limit: Duration) -> io::Result<TcpStream> {
        self.connected.lock().unwrap().push(address);
        match self.server {
            Some(server) if address.ip() == ip(PUBLIC) => {
                TcpStream::connect_timeout(&server, limit)
            }
            _ => Err(ErrorKind::ConnectionRefused.into()),
        }
    }
}

fn fake(server: Option<SocketAddr>) -> (Arc<Fake>, Proxy) {
    let outside = Arc::new(Fake {
        server,
        own: vec![(ip("192.168.1.5"), 24), (ip(HOME), 64)],
        lookups: Mutex::default(),
        connected: Mutex::default(),
    });
    let proxy = Proxy {
        outside: outside.clone(),
        head: Duration::from_secs(20),
        connect: Duration::from_secs(20),
        idle: Duration::from_secs(20),
    };
    (outside, proxy)
}

#[test]
fn one_private_address_refuses_the_whole_name() {
    let (outside, proxy) = fake(None);
    let permitted = |name: &str| proxy.permitted(&Host::Name(name.into()), 443);
    let expected: Vec<SocketAddr> = vec![
        "1.1.1.1:443".parse().unwrap(),
        "[2606:4700::1111]:443".parse().unwrap(),
    ];
    assert_eq!(permitted("public.example"), Ok(expected));
    for name in [
        "rebind.example",
        "mixed.example",
        "mixed6.example",
        "mapped.example",
        "nas.example",
    ] {
        assert_eq!(permitted(name), Err(Refusal::Blocked), "{name}");
    }
    assert_eq!(permitted("missing.example"), Err(Refusal::Unreachable));
    assert!(outside.connected.lock().unwrap().is_empty());

    // Without knowing its own addresses, this side allows nothing.
    let blind = Proxy {
        outside: Arc::new(Fake {
            server: None,
            own: vec![],
            lookups: Mutex::default(),
            connected: Mutex::default(),
        }),
        ..proxy
    };
    assert_eq!(
        blind.permitted(&Host::Address(ip(PUBLIC)), 443),
        Err(Refusal::Blocked)
    );
}

fn tunnel(target: &str) -> Result<Request, Refusal> {
    parse(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}").as_bytes())
}

#[test]
fn hosts_and_ports_are_read_strictly() {
    let name = |name: &str| Host::Name(name.into());
    for (target, host, port) in [
        ("example.com:443", name("example.com"), 443),
        ("Example.COM.:80", name("example.com"), 80),
        ("a_b.x-1.example:443", name("a_b.x-1.example"), 443),
        ("wlan.example:443", name("wlan.example"), 443),
        ("1.1.1.1:443", Host::Address(ip(PUBLIC)), 443),
        (
            "[2606:4700::1111]:80",
            Host::Address(ip("2606:4700::1111")),
            80,
        ),
    ] {
        let kind = Kind::Tunnel;
        assert_eq!(tunnel(target), Ok(Request { host, port, kind }), "{target}");
    }
    for target in [
        "example.com:22",
        "example.com:25",
        "example.com:0",
        "example.com:8080",
        "example.com:3128",
        "example.com:65535",
        "1.1.1.1:22",
        "localhost:80",
        "LOCALHOST.:443",
        "a.localhost:80",
        "printer.local:80",
        "nas.lan:443",
        "router.home.arpa:80",
        "1.1.168.192.in-addr.arpa:80",
        "vault.internal:443",
        "router:80",
        "127.1:80",
        "2130706433:80",
        "0x7f000001:80",
        "0177.0.0.1:80",
        "127.0.0.0x1:80",
        "1.2.3.4.5:80",
        "user@example.com:443",
        "user:pass@example.com:443",
    ] {
        assert_eq!(tunnel(target), Err(Refusal::Blocked), "{target}");
    }
    for target in [
        "",
        ":443",
        ".:443",
        "example.com",
        "example.com:",
        "example.com:+80",
        "example.com:080443",
        "example.com:99999",
        "example.com:80:80",
        "example..com:443",
        "-a.example:443",
        "ex%61mple.com:443",
        "exa\u{e4}mple.com:443",
        "http://example.com:443",
        "example.com/:443",
        "[::1:80",
        "::1:80",
        "[::1]x:80",
        "[fe80::1%eth0]:80",
        "[127.0.0.1]:80",
        "example.com\0:443",
    ] {
        assert_eq!(tunnel(target), Err(Refusal::Malformed), "{target:?}");
    }
    let long = format!("{}:443", ["a".repeat(63).as_str(); 4].join("."));
    assert_eq!(tunnel(&long), Err(Refusal::Malformed));
}

fn rewritten(head: &str) -> Result<(String, u64), Refusal> {
    match parse(head.as_bytes())?.kind {
        Kind::Request { head, body } => Ok((String::from_utf8(head).unwrap(), body)),
        Kind::Tunnel => panic!("not a plain request"),
    }
}

#[test]
fn a_plain_request_is_rewritten_for_its_server() {
    let request = "GET http://public.example/ubuntu/a?b=c HTTP/1.1\r\n\
        Host: other.example\r\nUser-Agent: apt\r\nProxy-Connection: keep-alive\r\n\
        proxy-authorization: Basic c2VjcmV0\r\nConnection: keep-alive, X-Hop\r\n\
        Keep-Alive: 5\r\nX-Hop: 1\r\nTE: trailers\r\nUpgrade: h2c\r\nRange:  bytes=0-1 ";
    assert_eq!(
        rewritten(request).unwrap(),
        (
            "GET /ubuntu/a?b=c HTTP/1.1\r\nHost: public.example\r\nUser-Agent: apt\r\n\
             Range: bytes=0-1\r\nConnection: close\r\n\r\n"
                .into(),
            0
        )
    );
    for (line, first) in [
        ("GET http://a.example HTTP/1.1", "GET / HTTP/1.1"),
        ("GET http://a.example?q HTTP/1.0", "GET /?q HTTP/1.0"),
        ("HEAD HTTP://a.example:443/x HTTP/1.1", "HEAD /x HTTP/1.1"),
        ("DELETE http://a.example//y HTTP/1.1", "DELETE //y HTTP/1.1"),
        // An @ after the host is only a part of the path.
        ("GET http://a.example/@x HTTP/1.1", "GET /@x HTTP/1.1"),
    ] {
        let (head, _) = rewritten(line).unwrap();
        assert_eq!(head.lines().next(), Some(first));
        assert!(head.ends_with("\r\nConnection: close\r\n\r\n"));
    }
    let (head, body) = rewritten("POST http://a.example/ HTTP/1.1\r\nContent-Length: 12").unwrap();
    assert!(head.contains("\r\nContent-Length: 12\r\n") && body == 12);
}

#[test]
fn a_request_that_could_be_read_in_two_ways_is_refused() {
    let get = "GET http://public.example/ HTTP/1.1";
    for (head, refusal) in [
        (
            "GET http://public.example:22/ HTTP/1.1".into(),
            Refusal::Blocked,
        ),
        (
            "GET http://u@public.example/ HTTP/1.1".into(),
            Refusal::Blocked,
        ),
        (
            "GET http://u:p@public.example/ HTTP/1.1".into(),
            Refusal::Blocked,
        ),
        ("GET http://localhost/ HTTP/1.1".into(), Refusal::Blocked),
        (
            format!("{get}\r\nTransfer-Encoding: chunked"),
            Refusal::LengthRequired,
        ),
        (
            "GET https://public.example/ HTTP/1.1".into(),
            Refusal::Malformed,
        ),
        (
            "GET ftp://public.example/ HTTP/1.1".into(),
            Refusal::Malformed,
        ),
        ("GET / HTTP/1.1".into(), Refusal::Malformed),
        ("GET http:///x HTTP/1.1".into(), Refusal::Malformed),
        (
            "GET http://public.example\\@x/ HTTP/1.1".into(),
            Refusal::Blocked,
        ),
        (
            "GET http://public.example/#x HTTP/1.1".into(),
            Refusal::Malformed,
        ),
        (
            "GET http://public.example/ HTTP/2".into(),
            Refusal::Malformed,
        ),
        (
            "GET  http://public.example/ HTTP/1.1".into(),
            Refusal::Malformed,
        ),
        (
            "GET http://public.example/ x HTTP/1.1".into(),
            Refusal::Malformed,
        ),
        (
            "TRACE http://public.example/ HTTP/1.1".into(),
            Refusal::Malformed,
        ),
        (
            "get http://public.example/ HTTP/1.1".into(),
            Refusal::Malformed,
        ),
        (String::new(), Refusal::Malformed),
        (format!("{get}\r\n folded: x"), Refusal::Malformed),
        (format!("{get}\r\nName : x"), Refusal::Malformed),
        (format!("{get}\r\nno colon"), Refusal::Malformed),
        (format!("{get}\r\nA: x\nHost: y"), Refusal::Malformed),
        (format!("{get}\r\nA: x\rB: y"), Refusal::Malformed),
        (format!("{get}\r\nA: \0"), Refusal::Malformed),
        (format!("{get}\r\nContent-Length: +1"), Refusal::Malformed),
        (format!("{get}\r\nContent-Length: 1, 1"), Refusal::Malformed),
        (
            format!("{get}\r\nContent-Length: 1\r\nContent-Length: 2"),
            Refusal::Malformed,
        ),
    ] {
        assert_eq!(rewritten(&head), Err(refusal), "{head:?}");
    }
    // Naming the length as a header of this hop does not hide it.
    let hidden = format!("{get}\r\nConnection: content-length\r\nContent-Length: 3");
    let (head, body) = rewritten(&hidden).unwrap();
    assert!(head.contains("Content-Length: 3") && body == 3);
    assert!(parse(b"GET http://public.example/\xff HTTP/1.1").is_err());
}

/// The guest's end of a running proxy, as an address clients can connect to.
fn attached(proxy: Proxy) -> (SocketAddr, impl Port) {
    let (guest, host) = pair();
    proxy.attach(host).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (reader, writer) = (guest.share().unwrap(), guest.share().unwrap());
    std::thread::spawn(move || arx_guest::simple::egress::forward(&listener, reader, writer));
    (address, guest)
}

fn client(address: SocketAddr, request: &str) -> TcpStream {
    let mut client = TcpStream::connect(address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    client.write_all(request.as_bytes()).unwrap();
    client
}

fn answer(address: SocketAddr, request: &str) -> String {
    let mut text = String::new();
    client(address, request).read_to_string(&mut text).unwrap();
    text
}

/// Read up to and including the empty line.
fn read_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

/// A server for `count` connections.
fn server<T: Send + 'static>(
    count: usize,
    serve: impl Fn(TcpStream) -> T + Send + Sync + 'static,
) -> (SocketAddr, JoinHandle<Vec<T>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let serve = Arc::new(serve);
    let done = std::thread::spawn(move || {
        let threads: Vec<_> = (0..count)
            .map(|_| {
                let (stream, serve) = (listener.accept().unwrap().0, serve.clone());
                stream
                    .set_read_timeout(Some(Duration::from_secs(30)))
                    .unwrap();
                std::thread::spawn(move || serve(stream))
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect()
    });
    (address, done)
}

#[test]
fn a_refused_request_gets_an_answer_and_no_connection() {
    let (outside, proxy) = fake(None);
    let (address, _guest) = attached(proxy);
    for host in [
        "127.0.0.1:22",
        "localhost:80",
        "192.168.1.1:80",
        "10.0.0.1:80",
        "172.16.0.1:80",
        "100.64.0.1:443",
        "169.254.169.254:80",
        "[::1]:80",
        "[fc00::1]:80",
        "[fe80::1]:80",
        "[::ffff:127.0.0.1]:80",
        "[2a02:1234:5678:9a00::20]:443",
        "public.example:22",
        "rebind.example:443",
        "mixed.example:443",
        "nas.example:80",
    ] {
        let connect = format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert_eq!(answer(address, &connect), FORBIDDEN, "{host}");
        let get = format!("GET http://{host}/ HTTP/1.1\r\nHost: public.example\r\n\r\n");
        assert_eq!(answer(address, &get), FORBIDDEN, "{host}");
    }
    assert!(outside.connected.lock().unwrap().is_empty());
    // Not even a lookup, where the name or the port already decides.
    let lookups = outside.lookups.lock().unwrap().clone();
    assert!(!lookups.iter().any(|name| name == "public.example"));

    for bad in [
        "nonsense\r\n\r\n",
        "\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: public.example\r\n\r\n",
    ] {
        assert_eq!(answer(address, bad), BAD, "{bad:?}");
    }
    let long = format!(
        "GET http://public.example/ HTTP/1.1\r\nA: {}\r\n\r\n",
        "a".repeat(16 * 1024)
    );
    assert_eq!(answer(address, &long), BAD);
    for host in ["missing.example", "dead.example"] {
        let connect = format!("CONNECT {host}:443 HTTP/1.1\r\n\r\n");
        assert_eq!(answer(address, &connect), GATEWAY, "{host}");
    }
    assert_eq!(outside.connected.lock().unwrap().len(), 2);
}

#[test]
fn a_tunnel_carries_bytes_both_ways_and_ends_with_either_side() {
    let (upstream, served) = server(1, |mut stream| {
        let mut hello = [0; 5];
        stream.read_exact(&mut hello).unwrap();
        stream.write_all(b"hi").unwrap();
        // The client finishes first and still gets the rest.
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).unwrap();
        stream.write_all(&vec![b'z'; 1_000_000]).unwrap();
        (hello, rest.len())
    });
    let (outside, proxy) = fake(Some(upstream));
    let (address, _guest) = attached(proxy);
    // Some clients do not wait for the answer.
    let request = "CONNECT public.example:443 HTTP/1.1\r\n\r\nhello";
    let mut client = client(address, request);
    assert_eq!(
        read_head(&mut client),
        "HTTP/1.1 200 Connection Established\r\n\r\n"
    );
    let mut hi = [0; 2];
    client.read_exact(&mut hi).unwrap();
    client.write_all(&vec![b'y'; 700_000]).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).unwrap();
    assert!(&hi == b"hi" && rest == vec![b'z'; 1_000_000]);
    assert_eq!(served.join().unwrap(), [(*b"hello", 700_000)]);
    // Exactly the checked address, not the name again.
    assert_eq!(
        *outside.connected.lock().unwrap(),
        ["1.1.1.1:443".parse().unwrap()]
    );
    assert_eq!(outside.lookups.lock().unwrap().len(), 1);
}

#[test]
fn a_plain_request_reaches_its_server_and_a_second_one_does_not() {
    let (upstream, served) = server(1, |mut stream| {
        let head = read_head(&mut stream);
        let mut body = [0; 4];
        stream.read_exact(&mut body).unwrap();
        // Anything more would arrive now.
        stream
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        assert!(stream.read(&mut [0]).is_err());
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nfine")
            .unwrap();
        (head, body)
    });
    let (_outside, proxy) = fake(Some(upstream));
    let (address, _guest) = attached(proxy);
    let reply = answer(
        address,
        "POST http://public.example/up HTTP/1.1\r\nHost: x\r\nProxy-Connection: keep-alive\r\n\
         Content-Length: 4\r\n\r\nbodyGET http://rebind.example/ HTTP/1.1\r\n\r\n",
    );
    assert!(reply.ends_with("\r\n\r\nfine"), "{reply}");
    assert_eq!(
        served.join().unwrap(),
        [(
            "POST /up HTTP/1.1\r\nHost: public.example\r\nContent-Length: 4\r\n\
             Connection: close\r\n\r\n"
                .into(),
            *b"body"
        )]
    );
}

#[test]
fn many_connections_run_at_once() {
    const COUNT: usize = 100;
    let (upstream, served) = server(COUNT, |mut stream| {
        let head = read_head(&mut stream);
        let path = head.split(' ').nth(1).unwrap().to_owned();
        stream
            .write_all(path.repeat(50_000 / path.len()).as_bytes())
            .unwrap();
    });
    let (_outside, proxy) = fake(Some(upstream));
    let (address, _guest) = attached(proxy);
    // More than there are streams: the rest wait their turn.
    let clients: Vec<_> = (0..COUNT)
        .map(|at| {
            std::thread::spawn(move || {
                let request = format!("GET http://public.example/{at}- HTTP/1.1\r\n\r\n");
                let reply = answer(address, &request);
                let path = format!("/{at}-");
                assert_eq!(reply, path.repeat(50_000 / path.len()));
            })
        })
        .collect();
    for client in clients {
        client.join().unwrap();
    }
    served.join().unwrap();
}

/// What a VM's end does: QEMU is killed, so the port closes.
#[test]
fn a_closed_port_ends_a_running_download() {
    let (arrived, arrivals) = mpsc::channel();
    let (upstream, served) = server(2, move |mut stream| {
        let head = read_head(&mut stream);
        arrived.send(()).unwrap();
        // Until the proxy hangs up.
        if head.contains("/endless") {
            while stream.write_all(&[0; 4096]).is_ok() {}
        } else {
            assert_eq!(stream.read(&mut [0]).unwrap_or(0), 0);
        }
    });
    let (_outside, proxy) = fake(Some(upstream));
    let (address, guest) = attached(proxy);
    let mut busy = client(
        address,
        "GET http://public.example/endless HTTP/1.1\r\n\r\n",
    );
    let mut silent = client(address, "GET http://public.example/silent HTTP/1.1\r\n\r\n");
    busy.read_exact(&mut vec![0; 1_000_000]).unwrap();
    for _ in 0..2 {
        arrivals.recv_timeout(Duration::from_secs(20)).unwrap();
    }
    let started = Instant::now();
    guest.close();
    served.join().unwrap();
    assert_eq!(silent.read(&mut [0]).unwrap_or(0), 0);
    // Not after the idle limit: at once.
    assert!(started.elapsed() < Duration::from_secs(10));
}

/// QEMU on Windows reads nothing from its pipe while it waits for this side to
/// read it. So whatever the VM does, this side must go on reading.
#[test]
fn a_vm_that_reads_nothing_cannot_block_the_port() {
    let (upstream, _served) = server(1, |mut stream| {
        read_head(&mut stream);
        while stream.write_all(&[0; 4096]).is_ok() {}
    });
    let (_outside, proxy) = fake(Some(upstream));
    let (mut guest, host) = pair();
    proxy.attach(host).unwrap();
    let (done, ended) = mpsc::channel();
    std::thread::spawn(move || {
        // Its answer fills the port, and then every thread waits to write.
        Frame::Open { id: 1 }.write(&mut guest).unwrap();
        let bytes = b"GET http://public.example/ HTTP/1.1\r\n\r\n".to_vec();
        Frame::Data { id: 1, bytes }.write(&mut guest).unwrap();
        // This side has enough of it at some point, and may close the port.
        for id in 2..20_000 {
            let open = Frame::Open { id }.write(&mut guest);
            if open.and(Frame::Reset { id }.write(&mut guest)).is_err() {
                break;
            }
        }
        done.send(()).unwrap();
    });
    ended.recv_timeout(Duration::from_secs(30)).unwrap();
}

#[test]
fn a_client_that_leaves_ends_its_download() {
    let (upstream, served) = server(1, |mut stream| {
        read_head(&mut stream);
        while stream.write_all(&[0; 4096]).is_ok() {}
    });
    let (_outside, proxy) = fake(Some(upstream));
    let (address, _guest) = attached(proxy);
    let mut client = client(address, "GET http://public.example/ HTTP/1.1\r\n\r\n");
    client.read_exact(&mut [0; 10_000]).unwrap();
    drop(client);
    served.join().unwrap();
}

#[test]
fn silent_connections_are_closed() {
    let (upstream, served) = server(1, |mut stream| {
        read_head(&mut stream);
        for _ in 0..4 {
            std::thread::sleep(Duration::from_millis(800));
            stream.write_all(b".").unwrap();
        }
        stream.read(&mut [0]).unwrap_or(0)
    });
    let (_outside, proxy) = fake(Some(upstream));
    let (address, _guest) = attached(Proxy {
        head: Duration::from_millis(500),
        idle: Duration::from_secs(3),
        ..proxy
    });
    // A head that never ends.
    let started = Instant::now();
    assert_eq!(answer(address, "GET http://public.exa"), BAD);
    // A server that pauses keeps its connection, one that stops loses it.
    let mut client = client(address, "GET http://public.example/ HTTP/1.1\r\n\r\n");
    let mut dots = [0; 4];
    client.read_exact(&mut dots).unwrap();
    assert_eq!(client.read(&mut [0]).unwrap_or(0), 0);
    assert_eq!((&dots, served.join().unwrap()), (b"....", vec![0]));
    assert!(started.elapsed() < Duration::from_secs(18));
}
