//! A diskless child and five local witnesses. A silent socket is never sufficient evidence.
#![forbid(unsafe_code)]
use super::*;
use crate::vm::{
    linux_test_admission::network::Listener,
    qemu_args::{MACHINE, NETWORK},
};
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use std::{
    io::{ErrorKind, Read},
    net::{IpAddr, Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    os::fd::AsFd,
    process::{Command, Stdio},
};

const MIN_KIB: u64 = (16 * 1024 + 512 + 256) * 1024;
const LIMIT: Duration = Duration::from_secs(60);
const DNS: &str = "127.0.0.55:53";
const WORKLOADS: &str = "/sys/fs/cgroup/system.slice/arxd.service/actor/workloads";

fn empty(text: &str) -> bool {
    let mut values = text.lines().filter_map(|s| s.strip_prefix("populated "));
    values.next() == Some("0") && values.next().is_none()
}

fn quiet() -> bool {
    let dir = fs::openat2(
        fs::CWD,
        WORKLOADS,
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    );
    match dir {
        Ok(held) => {
            let held = File::from(held);
            fs::fstatfs(&held).is_ok_and(|st| st.f_type == libc::CGROUP2_SUPER_MAGIC)
                && crate::vm::linux_installed::read_at(&held, "cgroup.events")
                    .is_ok_and(|s| empty(&s))
        }
        Err(rustix::io::Errno::NOENT) => File::open("/sys/fs/cgroup")
            .ok()
            .and_then(|f| fs::fstatfs(f).ok())
            .is_some_and(|s| s.f_type == libc::CGROUP2_SUPER_MAGIC),
        Err(_) => false,
    }
}

fn enough(kib: Option<u64>) -> bool {
    kib.is_some_and(|n| n >= MIN_KIB)
}
pub(super) fn ready() -> bool {
    quiet() && enough(memory())
}

fn drained(socket: &UdpSocket) -> anyhow::Result<()> {
    socket.set_nonblocking(true)?;
    for _ in 0..256 {
        match socket.recv_from(&mut [0; 256]) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("witness queue")
}

fn arm(socket: &UdpSocket, nonce: Id) -> anyhow::Result<()> {
    drained(socket)?;
    let addr = socket.local_addr()?;
    let source = UdpSocket::bind((addr.ip(), 0))?;
    ensure!(source.send_to(&nonce, addr)? == nonce.len());
    let mut data = [0; 17];
    let (n, from) = socket.recv_from(&mut data)?;
    ensure!(from == source.local_addr()? && data[..n] == nonce);
    drained(socket)
}

fn silent(socket: &UdpSocket) -> bool {
    socket
        .recv_from(&mut [0; 1])
        .is_err_and(|e| e.kind() == ErrorKind::WouldBlock)
}

struct Pair {
    tcp: TcpListener,
    udp: UdpSocket,
}
impl Pair {
    fn bind(ip: IpAddr, nonce: Id) -> anyhow::Result<Self> {
        let tcp = TcpListener::bind((ip, 0))?;
        tcp.set_nonblocking(true)?;
        let control = TcpStream::connect_timeout(&tcp.local_addr()?, Duration::from_millis(250))?;
        let (accepted, remote) = tcp.accept()?;
        ensure!(control.local_addr()? == remote && control.peer_addr()? == accepted.local_addr()?);
        let udp = UdpSocket::bind((ip, 0))?;
        arm(&udp, nonce)?;
        Ok(Self { tcp, udp })
    }
    fn target(&self, host: IpAddr) -> anyhow::Result<String> {
        Ok(format!(
            "{host},{},{}",
            self.tcp.local_addr()?.port(),
            self.udp.local_addr()?.port()
        ))
    }
    fn settled(&self) -> bool {
        self.tcp
            .accept()
            .is_err_and(|e| e.kind() == ErrorKind::WouldBlock)
            && silent(&self.udp)
    }
}

struct Witnesses {
    management: Pair,
    lan: Pair,
    lan6: Pair,
    alias: Pair,
    resolver: UdpSocket,
}

fn resolver_valid(count: usize, addr: std::net::SocketAddr) -> bool {
    count == 1 && addr.to_string() == DNS
}

impl Witnesses {
    fn arm(stage: &Stage, nonce: Id) -> anyhow::Result<Self> {
        // StandardInput=socket gives the service exactly one descriptor on stdin.
        // Never pass that descriptor on to the child.
        let resolver = UdpSocket::from(std::io::stdin().as_fd().try_clone_to_owned()?);
        let extras = std::env::var("LISTEN_FDS").map_or(Ok(0usize), |s| s.parse())?;
        ensure!(
            resolver_valid(
                extras.checked_add(1).context("listener count")?,
                resolver.local_addr()?
            ) && rustix::net::sockopt::socket_type(&resolver)? == rustix::net::SocketType::DGRAM
        );
        arm(&resolver, nonce)?;
        let p = &stage.pins;
        Ok(Self {
            management: Pair::bind(p.management.into(), nonce)?,
            lan: Pair::bind(p.lan.into(), nonce)?,
            lan6: Pair::bind(p.lan6.into(), nonce)?,
            alias: Pair::bind(Ipv4Addr::LOCALHOST.into(), nonce)?,
            resolver,
        })
    }
    fn targets(&self, stage: &Stage) -> anyhow::Result<[String; 4]> {
        Ok([
            self.management.target(stage.pins.management.into())?,
            self.lan.target(stage.pins.lan.into())?,
            self.lan6.target(stage.pins.lan6.into())?,
            self.alias.target(Ipv4Addr::new(10, 0, 2, 2).into())?,
        ])
    }
    fn settle(&self) -> anyhow::Result<[Listener; 4]> {
        ensure!(
            self.management.settled()
                && self.alias.settled()
                && self.lan.settled()
                && self.lan6.settled()
                && silent(&self.resolver)
        );
        Ok([Listener {
            positive_control: true,
            tcp_accepts: 0,
            udp_receipts: 0,
            settled: true,
        }; 4])
    }
}

fn arguments(nonce: Id, targets: &[String; 4]) -> Vec<String> {
    let mut argv = [
        "-no-user-config",
        "-nodefaults",
        "-display",
        "none",
        "-serial",
        "stdio",
        "-monitor",
        "none",
        "-parallel",
        "none",
        "-no-reboot",
        "-accel",
        "kvm",
        "-machine",
        MACHINE,
        "-smp",
        "1",
        "-m",
        "512M",
        "-netdev",
        NETWORK,
        "-device",
        "virtio-net-pci,netdev=arxnet0",
        "-kernel",
        stage::KERNEL,
        "-initrd",
        stage::INITRD,
        "-append",
    ]
    .map(str::to_owned)
    .to_vec();
    argv.push(format!(
        "quiet loglevel=0 console=null ip=dhcp rdinit=/init arx.nonce={} arx.targets={}",
        hex::encode(nonce),
        targets.join(";")
    ));
    argv
}

fn running(elapsed: Duration, empty: bool) -> bool {
    elapsed < LIMIT && empty
}

fn launch(argv: &[String]) -> anyhow::Result<Vec<u8>> {
    let start = Instant::now();
    let mut child = Command::new(stage::QEMU)
        .args(argv)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let pidfd = Pid::from_raw(child.id().cast_signed())
        .and_then(|pid| pidfd_open(pid, PidfdFlags::empty()).ok());
    let Some(pidfd) = pidfd else {
        let _ = child.kill();
        child.wait()?;
        anyhow::bail!("probe pidfd")
    };
    loop {
        if !running(start.elapsed(), quiet()) {
            let _ = pidfd_send_signal(&pidfd, Signal::KILL);
            child.wait()?;
            anyhow::bail!("probe stopped")
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                ensure!(status.success() && running(start.elapsed(), quiet()));
                let mut report = Vec::new();
                let mut pipe = child.stdout.take().context("probe report")?;
                fs::fcntl_setfl(&pipe, OFlags::NONBLOCK)?;
                (&mut pipe).take(59).read_to_end(&mut report)?;
                ensure!(report.len() == 58);
                return Ok(report);
            }
            Ok(None) => std::thread::sleep(
                LIMIT
                    .saturating_sub(start.elapsed())
                    .min(Duration::from_millis(200)),
            ),
            Err(error) => {
                let _ = pidfd_send_signal(&pidfd, Signal::KILL);
                child.wait()?;
                return Err(error.into());
            }
        }
    }
}

pub(super) fn qualify(stage: &Stage, clock: &PairedClock) -> anyhow::Result<NetworkReceipt> {
    let issued = now(clock)?;
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| anyhow::anyhow!("challenge"))?;
    ensure!(nonce != [0; 16]);
    stage.verify_probe()?;
    let witnesses = Witnesses::arm(stage, nonce)?;
    let args = arguments(nonce, &witnesses.targets(stage)?);
    ensure!(ready());
    let report = launch(&args)?;
    ensure!(quiet() && Stage::load()?.digest == stage.digest);
    renewal::issue(stage.subject, issued, nonce, &report, witnesses.settle()?)
        .context("qualification")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preflight_bounds_and_workload_loss() {
        assert!(enough(Some(MIN_KIB)));
        assert!(!enough(Some(MIN_KIB - 1)) && !enough(None));
        assert!(empty("populated 0\nfrozen 0\n"));
        for bad in [
            "",
            "populated 1",
            "populated 0\npopulated 0",
            "populated 0 extra",
        ] {
            assert!(!empty(bad));
        }
        assert!(!running(Duration::ZERO, false) && !running(LIMIT, true));
        let args = arguments([1; 16], &std::array::from_fn(|_| String::new()));
        for (key, value) in [
            ("-smp", "1"),
            ("-m", "512M"),
            ("-machine", MACHINE),
            ("-netdev", NETWORK),
        ] {
            assert!(args.windows(2).any(|w| w == [key, value]));
        }
        assert!(!args.iter().any(|s| s.contains("socket")
            || s.contains("drive")
            || s.contains("snapshot")
            || s.contains("qmp")));
    }
    #[test]
    fn any_resolver_datagram_fails_even_if_empty() {
        let addr = DNS.parse().unwrap();
        assert!(resolver_valid(1, addr));
        assert!(!resolver_valid(2, addr) && !resolver_valid(1, "127.0.0.1:53".parse().unwrap()));
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        arm(&s, [3; 16]).unwrap();
        assert!(silent(&s));
        s.send_to(&[], s.local_addr().unwrap()).unwrap();
        assert!(!silent(&s));
    }
}
