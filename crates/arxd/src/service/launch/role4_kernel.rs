//! Role 4's live Linux kernel (D2-2 C2). The entry gate adopts fd 3 and hands it here.
//! The parent is pinned by the inherited socket's own `SO_PEERPIDFD`, never by reopening the
//! numeric parent PID. **Unverified on real hardware.**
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
    process::{getgid, getpid, getppid, getuid},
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
}

/// Arms this thread's exec monitor: the original kept by the caller, a duplicate for
/// record 7. Any failure, a perf denial (`EPERM`/`EACCES`) included, is `None`.
fn arm() -> Option<(ExecMonitor, OwnedFd)> {
    match ExecMonitor::arm_current_thread() {
        Ok(monitor) => {
            let fd = monitor.try_clone_fd().ok()?;
            Some((monitor, fd))
        }
        Err(ExecMonitorError::Denied(_) | _) => None,
    }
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
        // The socket's own peer pidfd: the task that listened on `launch.sock`, pinned by
        // the kernel at connect time, never a reopened numeric PID.
        let Ok(pidfd) = net::peer_pidfd(&self.socket) else {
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
        let (monitor, fd) = arm()?;
        self.monitor = Some(monitor);
        Some(fd)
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

    fn census(&mut self, received: &[OwnedFd], fields: &Confirmed) -> bool {
        matches!(net::channel_state(&self.socket), Ok(net::Channel::Quiet))
            && self.parent_pidfd.as_ref().is_some_and(net::pidfd_live)
            && self
                .monitor
                .as_ref()
                .is_some_and(|m| matches!(m.poll_state(), MonitorState::Live))
            && self.check_confirm(received, fields)
    }

    fn release(&mut self) {
        self.parent_pidfd = None;
        self.monitor = None;
        let _ = rustix::net::shutdown(&self.socket, rustix::net::Shutdown::Both);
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
    let status = role4::run(Live {
        socket,
        parent: 0,
        parent_pidfd: None,
        monitor: None,
    });
    debug_assert!(status == 0 || status == BODY_REFUSED);
    status
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::launch::registration::Received;

    const CHILD_ENV: &str = "ARX_ROLE4_PERF_DENIAL_CHILD";
    const MARKER: &str = "role4-perf-denial: refused before any record";

    /// Role 4's body with the live arming and a probe channel that records any I/O.
    struct Probe {
        io: usize,
        released: bool,
    }

    impl Actor for Probe {
        type Fd = OwnedFd;
        fn preconditions(&mut self) -> bool {
            true
        }
        fn arm_monitor(&mut self) -> Option<OwnedFd> {
            arm().map(|(_, fd)| fd)
        }
        fn pid(&mut self) -> u32 {
            1
        }
        fn parent(&mut self) -> u32 {
            0
        }
        fn owner(&mut self) -> (u32, u32) {
            (1, 1)
        }
        fn start_ticks(&mut self) -> Option<u64> {
            None
        }
        fn now_ms(&mut self) -> Option<u64> {
            None
        }
        fn nonce(&mut self) -> Option<Nonce> {
            Some([7; 32])
        }
        fn send(&mut self, _: &[u8], _: &[&OwnedFd]) -> bool {
            self.io += 1;
            true
        }
        fn receive(&mut self, _: Kind) -> Option<Received<OwnedFd>> {
            self.io += 1;
            None
        }
        fn observes(&mut self, _: &Activation, _: u64) -> bool {
            false
        }
        fn own_evidence(&mut self) -> Option<Vec<OwnedFd>> {
            None
        }
        fn check_confirm(&mut self, _: &[OwnedFd], _: &Confirmed) -> bool {
            false
        }
        fn census(&mut self, _: &[OwnedFd], _: &Confirmed) -> bool {
            false
        }
        fn release(&mut self) {
            self.released = true;
        }
        fn wait_eof(&mut self) -> bool {
            false
        }
    }

    /// The re-executed child: a seccomp policy denies `perf_event_open` with `EACCES`, the
    /// live arming reports `Denied`, and Role 4's body refuses with exit 7 before it sends
    /// record 5 or receives anything. The parent test always runs it; it is never skipped.
    #[test]
    fn perf_denial_child() {
        if std::env::var_os(CHILD_ENV).is_none() {
            return;
        }
        crate::service::supervisor_seccomp::install_perf_denial_for_test().unwrap();
        assert_eq!(
            ExecMonitor::arm_current_thread().err(),
            Some(ExecMonitorError::Denied(13))
        );
        assert!(arm().is_none());
        let refused = role4::register(Probe {
            io: 0,
            released: false,
        })
        .err()
        .expect("a perf denial refuses registration");
        assert_eq!(refused.io, 0, "no record was sent or received");
        assert!(
            !refused.released,
            "the refusal hands the actor back to release"
        );
        let status = role4::run(Probe {
            io: 0,
            released: false,
        });
        assert_eq!(status, BODY_REFUSED);
        println!("{MARKER}");
    }

    #[test]
    fn a_perf_denial_refuses_role4_with_exit_seven_before_any_record() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "service::launch::role4_kernel::tests::perf_denial_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains(MARKER),
            "child {:?}\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
