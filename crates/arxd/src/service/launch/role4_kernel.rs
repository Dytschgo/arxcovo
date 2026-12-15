//! Role 4's live Linux kernel (D2-2 C2). The entry gate adopts fd 3 and hands it here.
//! **Unverified on real hardware.**
#![forbid(unsafe_code)]

use super::{
    registration::Received,
    role4::{self, Actor},
};
use crate::service::{
    exec_monitor::{ExecMonitor, ExecMonitorError, MonitorState},
    launch_uapi::{self, CellKind},
    linux_test_installed::actor::check_actor_status,
};
use arxcovo_b1::{
    net::{self, RecvError},
    protocol::{self, Activation, BODY_REFUSED, Confirmed, Credentials, Kind, Nonce},
    transition::dropped_profile,
};
use rustix::{
    fs::{self, Mode, OFlags},
    io::FdFlags,
    net::{RecvFlags, sockopt},
    process::{PidfdFlags, getgid, getpid, getppid, getuid, pidfd_open},
};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};

const PROC_SUPER_MAGIC: u64 = 0x9fa0;
const TEXT_MAX: u64 = 8192;

fn proc_text(path: &str) -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
    let magic = fs::fstatfs(&file).ok()?.f_type as u64;
    let mut text = String::new();
    file.take(TEXT_MAX + 1).read_to_string(&mut text).ok()?;
    (magic == PROC_SUPER_MAGIC && text.len() as u64 <= TEXT_MAX).then_some(text)
}

/// The live Role 4 kernel over the inherited registration socket.
pub(crate) struct Live {
    socket: OwnedFd,
    parent: u32,
    parent_pidfd: Option<OwnedFd>,
    monitor: Option<ExecMonitor>,
    denied: bool,
}

impl Live {
    /// Only descriptors 0–3 are open (plus the directory read to check it).
    fn exclusive() -> bool {
        let Ok(entries) = std::fs::read_dir("/proc/self/fd") else {
            return false;
        };
        let mut fds: Vec<i32> = entries
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
            .collect();
        fds.sort_unstable();
        // The directory handle itself is the one descriptor above 3.
        fds.len() == 5 && fds[..4] == [0, 1, 2, 3]
    }
}

impl Actor for Live {
    type Fd = OwnedFd;

    fn preconditions(&mut self) -> bool {
        // Restore close-on-exec first: nothing after this may leak the socket.
        if self.socket.as_raw_fd() != 3
            || rustix::io::fcntl_setfd(&self.socket, FdFlags::CLOEXEC).is_err()
            || !net::is_unix_seqpacket(&self.socket)
            || !Self::exclusive()
        {
            return false;
        }
        let Some(parent) = getppid() else {
            return false;
        };
        let Ok(pidfd) = pidfd_open(parent, PidfdFlags::empty()) else {
            return false;
        };
        let Ok(peer) = sockopt::socket_peercred(&self.socket) else {
            return false;
        };
        self.parent = parent.as_raw_nonzero().get().cast_unsigned();
        let status = proc_text("/proc/thread-self/status");
        let owner = (getuid().as_raw(), getgid().as_raw());
        let profile = status.as_deref().and_then(Credentials::parse);
        let bits = rustix::thread::capabilities_secure_bits().map(|b| b.bits());
        let ok = peer.pid == parent
            && peer.uid.as_raw() == 0
            && net::pidfd_live(&pidfd)
            && owner.0 != 0
            && status
                .as_deref()
                .is_some_and(|s| check_actor_status(s).is_ok_and(|ids| ids == owner))
            && matches!((profile, bits), (Some(c), Ok(b)) if dropped_profile(&c, b, owner))
            && sockopt::set_socket_passcred(&self.socket, true).is_ok();
        self.parent_pidfd = Some(pidfd);
        ok
    }

    fn arm_monitor(&mut self) -> Option<OwnedFd> {
        match ExecMonitor::arm_current_thread() {
            Ok(monitor) => {
                let fd = monitor.try_clone_fd().ok();
                self.monitor = Some(monitor);
                fd
            }
            Err(ExecMonitorError::Denied(_) | _) => {
                self.denied = true;
                None
            }
        }
    }

    fn pid(&mut self) -> u32 {
        getpid().as_raw_nonzero().get().cast_unsigned()
    }

    fn parent(&mut self) -> u32 {
        self.parent
    }

    fn owner(&mut self) -> (u32, u32) {
        (getuid().as_raw(), getgid().as_raw())
    }

    fn start_ticks(&mut self) -> Option<u64> {
        protocol::stat_start_ticks(&proc_text("/proc/self/stat")?)
    }

    fn now_ms(&mut self) -> Option<u64> {
        let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
        let secs = u64::try_from(now.tv_sec).ok()?;
        secs.checked_mul(1000)?
            .checked_add(u64::try_from(now.tv_nsec).ok()? / 1_000_000)
    }

    fn nonce(&mut self) -> Option<Nonce> {
        let mut nonce = [0_u8; 32];
        let filled =
            rustix::rand::getrandom(&mut nonce, rustix::rand::GetRandomFlags::empty()).ok()?;
        (filled == nonce.len()).then_some(nonce)
    }

    fn send(&mut self, record: &[u8], fds: &[&OwnedFd]) -> bool {
        let borrowed: Vec<_> = fds.iter().map(|fd| fd.as_fd()).collect();
        net::send(&self.socket, record, &borrowed).is_ok()
    }

    fn receive(&mut self, kind: Kind) -> Option<Received<OwnedFd>> {
        let m = net::receive(
            &self.socket,
            kind.wire_len(),
            kind.rights(),
            RecvFlags::empty(),
        )
        .ok()?;
        Some(Received {
            bytes: m.bytes,
            pid: m.credentials.pid.as_raw_nonzero().get().cast_unsigned(),
            uid: m.credentials.uid.as_raw(),
            gid: m.credentials.gid.as_raw(),
            fds: m.fds,
        })
    }

    fn observes(&mut self, a: &Activation, now_ms: u64) -> bool {
        self.monitor
            .as_ref()
            .is_some_and(|m| matches!(m.poll_state(), MonitorState::Live))
            && self
                .parent_pidfd
                .as_ref()
                .is_some_and(|pidfd| arxcovo_b1::kernel::actor_observes(a, pidfd, now_ms))
    }

    fn own_evidence(&mut self) -> Option<Vec<OwnedFd>> {
        let open =
            |path: &str| fs::open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).ok();
        Some(vec![
            open("/proc/self/exe")?,
            open("/proc/self/ns/pid")?,
            open("/proc/self/ns/user")?,
            open("/proc/self/ns/cgroup")?,
            open("/proc/self/ns/mnt")?,
        ])
    }

    fn check_confirm(&mut self, fds: &[OwnedFd], f: &Confirmed) -> bool {
        let [monitor, object] = fds else {
            return false;
        };
        let supervisor = monitor
            .try_clone()
            .ok()
            .and_then(|fd| ExecMonitor::from_received_fd(fd).ok())
            .is_some_and(|m| matches!(m.poll_state(), MonitorState::Live));
        supervisor
            && launch_uapi::check_received(
                object.as_fd(),
                CellKind::Generation,
                f.generation_object,
            )
            .is_ok_and(|generation| generation == f.generation)
    }

    fn wait_eof(&mut self) -> bool {
        // Registration is over: no receive deadline, and nothing but EOF is acceptable.
        if sockopt::set_socket_timeout(&self.socket, sockopt::Timeout::Recv, None).is_err() {
            return false;
        }
        matches!(
            net::receive(&self.socket, Kind::MAX_LEN, 0, RecvFlags::empty()),
            Err(RecvError::Eof)
        )
    }
}

/// Role 4's body over the adopted fd 3. Returns the exit status: 0 after registration and
/// EOF, [`BODY_REFUSED`] for every refusal, including a perf denial.
pub(crate) fn run(socket: OwnedFd) -> u8 {
    let mut live = Live {
        socket,
        parent: 0,
        parent_pidfd: None,
        monitor: None,
        denied: false,
    };
    let status = role4::run(&mut live);
    if live.denied { BODY_REFUSED } else { status }
}
