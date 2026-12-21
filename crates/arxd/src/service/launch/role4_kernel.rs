//! Role 4's live Linux kernel (D2-2 C2). The entry gate adopts fd 3 and hands it here.
//! The parent is pinned by the inherited socket's own `SO_PEERPIDFD`, never by reopening the
//! numeric parent PID. **Unverified on real hardware.**
#![forbid(unsafe_code)]

use super::{
    issuer_ready::kernel::{KernelChannel, Window},
    registration::Received,
    role4::{self, Actor},
};
use crate::service::{
    exec_monitor::{ExecMonitor, ExecMonitorError, MonitorState},
    launch_uapi::{self, CellKind},
    linux_test_installed::actor::check_actor_status,
};
use crate::service::{
    linux_test_installed::{
        actor::native::serve_registered,
        peer::{
            Churn, IssuerView, Latch, PeerSeen, ROSTER_MAX, Revocation, Sender, actor_task,
            bracketed_roster, check_supervisor_peer, filter_evidence,
            generation::{GenerationReader, link_revocation},
            lock_until,
            registered::{
                LinkAuthority, LinkFacts, MANAGER_BUDGET, PhaseTwo, manager_cutoff, publish_link,
                socket_live,
            },
            retry_churn, unit_cgroup, vanished,
            wire::peer_credentials,
        },
    },
    owner_agreement::{ArxdUnitQuery, ExpectedUnit, QueryRole},
};
use arxcovo_b1::{
    net::{self, RecvError},
    protocol::{self, Activation, BODY_REFUSED, Confirmed, Credentials, Digest, Kind, Nonce},
    transition::dropped_profile,
};
use rustix::{
    fs::{self, AtFlags, Mode, OFlags, StatxFlags},
    io::FdFlags,
    net::{RecvFlags, sockopt},
    process::{PidfdFlags, getgid, getpid, getppid, getuid, pidfd_open},
};
use std::{
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

const PROC_SUPER_MAGIC: u64 = 0x9fa0;
const TEXT_MAX: u64 = 8192;

/// One bounded procfs text; an open or read failure keeps its OS error.
fn proc_read(path: &str) -> anyhow::Result<String> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
    let magic = fs::fstatfs(&file)?.f_type as u64;
    let mut text = String::new();
    file.take(TEXT_MAX + 1).read_to_string(&mut text)?;
    anyhow::ensure!(
        magic == PROC_SUPER_MAGIC && text.len() as u64 <= TEXT_MAX,
        "procfs text"
    );
    Ok(text)
}

fn proc_text(path: &str) -> Option<String> {
    proc_read(path).ok()
}

/// One latched live census of the served link (ADR 0101 (c), D2-2 C3): the shared
/// post-handoff predicate ([`role4::served_census`]) over the retained registration
/// channel, then `kernel`. Any refusal (an unsolicited byte included) trips `latch` for
/// good, so the link never validates again.
fn latched_census(
    latch: &Latch,
    socket: BorrowedFd<'_>,
    window: &Window,
    kernel: impl FnOnce() -> bool,
) -> anyhow::Result<()> {
    if role4::served_census(latch.tripped(), || window.channel(socket).ok(), kernel) {
        Ok(())
    } else {
        latch.trip();
        anyhow::bail!("actor self-census failed")
    }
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

    fn serve(&mut self, link: role4::Served<OwnedFd>) -> bool {
        // Registration is over: no receive deadline on the registration channel.
        if sockopt::set_socket_timeout(&self.socket, sockopt::Timeout::Recv, None).is_err() {
            return false;
        }
        let (Some(monitor), Some(parent)) = (self.monitor.take(), self.parent_pidfd.take()) else {
            return false;
        };
        let Ok(socket) = self.socket.try_clone() else {
            return false;
        };
        let Ok(link) = LiveLink::open(link, socket, parent, monitor) else {
            return false;
        };
        let link: Arc<dyn LinkAuthority> = Arc::new(link);
        if publish_link(Arc::clone(&link)).is_err() {
            return false;
        }
        let status = serve_registered(&link);
        link.invalidate();
        // Session shutdown ends with the supervisor closing the registration channel.
        let ended = matches!(
            net::receive(&self.socket, Kind::MAX_LEN, 0, RecvFlags::empty()),
            Err(RecvError::Eof)
        );
        status == 0 && ended
    }
}

/// The actor's registered link as its P2 lane authority (ADR 0101 (c), D2-2 C3): every
/// original handle from records 5–9 plus a pinned manager connection. Its census reads only
/// this process's own procfs (a bracketed task roster: every task's IDs, groups, five
/// masks, `NoNewPrivs`, the inherited filter pinned at open and its own placement) and the
/// no-follow `O_PATH` leaf pin; it never opens a root-only `process` or `cgroup.procs` file
/// and never reopens a PID. The manager connection is taken under the caller's absolute
/// cutoff and a poisoned one refuses. **Unverified on real hardware.**
pub(crate) struct LiveLink {
    facts: LinkFacts,
    socket: OwnedFd,
    window: Arc<Window>,
    /// The registered supervisor's original pidfd and its pidfs identity.
    parent: OwnedFd,
    parent_id: (u64, u64),
    own: OwnedFd,
    monitor: ExecMonitor,
    supervisor_monitor: ExecMonitor,
    generation: GenerationReader,
    /// The issuer view the authority channel pinned from its first verified grant.
    view: OnceLock<IssuerView>,
    /// The no-follow `O_PATH` pin of this actor's own `actor/process` leaf.
    leaf_pin: OwnedFd,
    leaf: (u64, u64, u64),
    control_group: String,
    /// The inherited seccomp filter count at open (`Seccomp: 2`).
    filters: u64,
    unit: Mutex<ArxdUnitQuery>,
    expected: ExpectedUnit,
    latch: Latch,
    /// Record 8's confirmation over both Phase 1 stages, bound again by record 10.
    confirmation: Digest,
    /// The Phase 2 channel was handed off (one reader per phase, D2-2 C5).
    phase_two: AtomicBool,
}

/// Walks `/sys/fs/cgroup` to `path` one component at a time, `O_PATH | O_NOFOLLOW`.
fn pin_leaf(path: &str) -> Option<OwnedFd> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mut dir = fs::open("/sys/fs/cgroup", flags, Mode::empty()).ok()?;
    for part in path.split('/').filter(|p| !p.is_empty()) {
        if part == "." || part == ".." {
            return None;
        }
        dir = fs::openat(&dir, part, flags, Mode::empty()).ok()?;
    }
    Some(dir)
}

fn leaf_identity(pin: &OwnedFd) -> Option<(u64, u64, u64)> {
    let st = fs::statx(
        pin,
        "",
        AtFlags::EMPTY_PATH,
        StatxFlags::INO | StatxFlags::MNT_ID,
    )
    .ok()?;
    Some((
        st.stx_mnt_id,
        (u64::from(st.stx_dev_major) << 32) | u64::from(st.stx_dev_minor),
        st.stx_ino,
    ))
}

/// This process's own task IDs, from procfs only.
fn task_ids() -> anyhow::Result<Vec<u32>> {
    let directory = std::fs::File::open("/proc/self/task")?;
    #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
    let magic = fs::fstatfs(&directory)?.f_type as u64;
    anyhow::ensure!(magic == PROC_SUPER_MAGIC, "task roster outside procfs");
    let mut tids = Vec::new();
    for entry in
        std::fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))?.take(ROSTER_MAX + 1)
    {
        let name = entry?.file_name();
        tids.push(name.to_str().unwrap_or_default().parse()?);
    }
    Ok(tids)
}

/// One own task's procfs text, or a refusal that keeps its OS error for [`vanished`].
fn task_text(tid: u32, file: &str) -> anyhow::Result<String> {
    proc_read(&format!("/proc/self/task/{tid}/{file}"))
}

/// One actor self-census of every own task, retried only on transient churn (`retry_churn`):
/// a non-main task whose procfs entry vanished mid-census, or a roster that changed between
/// its two reads. A task refusal, any main-task error or a roster read without `main`
/// returns at once, and an accepted attempt checked every task of one stable roster.
fn actor_roster(
    main: u32,
    mut roster: impl FnMut() -> anyhow::Result<Vec<u32>>,
    mut task: impl FnMut(u32) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    retry_churn(|| {
        bracketed_roster(main, &mut roster, |tid| {
            task(tid).map_err(|error| {
                if tid != main && vanished(&error) {
                    Churn("actor task exited during the census").into()
                } else {
                    error
                }
            })
        })
        .map(drop)
    })
}

impl LiveLink {
    fn open(
        link: role4::Served<OwnedFd>,
        socket: OwnedFd,
        parent: OwnedFd,
        monitor: ExecMonitor,
    ) -> anyhow::Result<Self> {
        use anyhow::Context as _;
        let role4::Served {
            received,
            activation: a,
            confirmation,
            confirmed,
            ..
        } = link;
        let [supervisor_monitor, object]: [OwnedFd; 2] = received
            .try_into()
            .map_err(|_| anyhow::anyhow!("record 8 handles"))?;
        let supervisor_monitor = ExecMonitor::from_received_fd(supervisor_monitor)
            .map_err(|e| anyhow::anyhow!("supervisor monitor: {e:?}"))?;
        let own_pid = getpid().as_raw_nonzero().get().cast_unsigned();
        let facts = LinkFacts {
            supervisor: Sender {
                pid: a.supervisor_pid,
                uid: 0,
                gid: 0,
            },
            supervisor_start: a.supervisor_start,
            supervisor_image: a.supervisor_image,
            launch_id: a.launch_id,
            invocation: a.invocation,
            generation: confirmed.generation,
            boot: a.boot,
            installation: a.installation,
            namespaces: a.namespaces,
            owner: a.owner,
            child_pid: a.child_pid,
            child_start: confirmed.child_start,
        };
        anyhow::ensure!(
            facts.coherent() && own_pid == a.child_pid,
            "registered link facts"
        );
        let peer = net::peer_pidfd(&socket)?;
        let parent_id = net::pidfd_identity(&parent)?;
        anyhow::ensure!(
            net::pidfd_identity(&peer)? == parent_id,
            "registration peer task"
        );
        let own_cgroup = proc_text("/proc/self/cgroup").context("own cgroup")?;
        let control_group = unit_cgroup(&own_cgroup, "actor/process").context("actor placement")?;
        let filters = proc_text("/proc/thread-self/status")
            .as_deref()
            .and_then(filter_evidence)
            .context("actor inherited filter")?;
        let leaf_pin =
            pin_leaf(&format!("{control_group}/actor/process")).context("actor leaf pin")?;
        anyhow::ensure!(leaf_identity(&leaf_pin) == Some(a.leaf), "actor leaf");
        let expected = ExpectedUnit {
            invocation: a.invocation,
            main_pid: a.supervisor_pid,
            actor_pid: a.child_pid,
            control_group: control_group.clone(),
            revision: a.unit_definition,
        };
        let unit = ArxdUnitQuery::connect(QueryRole::Actor, Instant::now() + MANAGER_BUDGET)
            .map_err(|_| anyhow::anyhow!("manager connection refused"))?;
        let link = Self {
            facts,
            socket,
            window: Arc::default(),
            parent,
            parent_id,
            own: pidfd_open(getpid(), PidfdFlags::empty())?,
            monitor,
            supervisor_monitor,
            generation: GenerationReader::adopt(
                object,
                confirmed.generation_object,
                confirmed.generation,
            )?,
            view: OnceLock::new(),
            leaf_pin,
            leaf: a.leaf,
            control_group,
            filters,
            unit: Mutex::new(unit),
            expected,
            latch: Latch::default(),
            confirmation,
            phase_two: AtomicBool::new(false),
        };
        link.revalidate(Instant::now() + MANAGER_BUDGET)?;
        Ok(link)
    }

    /// Every own task, between two equal roster reads ([`actor_roster`]).
    fn roster(&self) -> anyhow::Result<()> {
        let main = getpid().as_raw_nonzero().get().cast_unsigned();
        actor_roster(main, task_ids, |tid| {
            actor_task(
                &task_text(tid, "status")?,
                &task_text(tid, "cgroup")?,
                self.facts.owner,
                self.filters,
                &self.control_group,
            )
        })
    }

    /// The kernel half of the live census; the latch and the quiet registration channel
    /// (before and after these checks) belong to [`latched_census`].
    fn kernel_census(&self) -> bool {
        let live = |m: &ExecMonitor| matches!(m.poll_state(), MonitorState::Live);
        self.roster().is_ok()
            && proc_text("/proc/self/cgroup").as_deref()
                == Some(format!("0::{}/actor/process\n", self.control_group).as_str())
            && leaf_identity(&self.leaf_pin) == Some(self.leaf)
            && live(&self.monitor)
            && live(&self.supervisor_monitor)
            && self.generation.live()
            && net::is_unix_seqpacket(&self.socket)
            && net::pidfd_live(&self.parent)
    }
}

impl LinkAuthority for LiveLink {
    fn facts(&self) -> LinkFacts {
        self.facts
    }

    fn check_lane(&self, socket: BorrowedFd<'_>) -> anyhow::Result<OwnedFd> {
        let checked = (|| -> anyhow::Result<OwnedFd> {
            let pidfd = net::peer_pidfd(socket)?;
            let seen = PeerSeen {
                credentials: peer_credentials(socket)?,
                pidfs: net::pidfd_identity(&pidfd)?,
                live: net::pidfd_live(&pidfd) && socket_live(socket),
            };
            let own = getpid().as_raw_nonzero().get().cast_unsigned();
            check_supervisor_peer(&seen, self.facts.supervisor, self.parent_id, own)
                .map_err(|fault| anyhow::anyhow!("supervisor lane peer: {fault:?}"))?;
            Ok(pidfd)
        })();
        if checked.is_err() {
            self.latch.trip();
        }
        checked
    }

    fn check_pidfd(&self, pidfd: BorrowedFd<'_>) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.latch.tripped()
                && net::pidfd_identity(pidfd).is_ok_and(|id| id == self.parent_id)
                && net::pidfd_live(pidfd),
            "registered supervisor handle"
        );
        Ok(())
    }

    fn census(&self) -> anyhow::Result<()> {
        latched_census(&self.latch, self.socket.as_fd(), &self.window, || {
            self.kernel_census()
        })
    }

    fn revalidate(&self, until: Instant) -> anyhow::Result<()> {
        self.census()?;
        // Contention for the manager connection counts against the same absolute `until`;
        // once it is held the absolute manager cutoff is fixed and handed to the query
        // itself, which starts no bus call after it. A poisoned connection refuses.
        let verified = lock_until(&self.unit, until).and_then(|mut unit| {
            let cutoff = manager_cutoff(until)?;
            unit.verify(
                self.parent.as_fd(),
                self.own.as_fd(),
                &self.expected,
                cutoff,
            )
            .map_err(|_| anyhow::anyhow!("manager refused the registered unit"))
        });
        if let Err(error) = verified {
            self.latch.trip();
            return Err(error);
        }
        self.census()?;
        anyhow::ensure!(Instant::now() < until, "manager revalidation cutoff");
        Ok(())
    }

    fn revocation(&self) -> Arc<dyn Revocation> {
        link_revocation(self.latch.clone(), self.generation.clone())
    }

    fn generation(&self) -> Option<GenerationReader> {
        Some(self.generation.clone())
    }

    fn issuer_view(&self) -> Option<IssuerView> {
        self.view.get().copied()
    }

    fn pin_issuer_view(&self, view: IssuerView) -> bool {
        *self.view.get_or_init(|| view) == view
    }

    fn invalidate(&self) {
        self.latch.trip();
        self.generation.retire();
    }

    /// Phase 2's own description of the registration socket with the supervisor's original
    /// pidfd, record 8's confirmation and the generation, once.
    fn issuer_ready_channel(&self) -> anyhow::Result<PhaseTwo> {
        anyhow::ensure!(
            !self.phase_two.swap(true, Ordering::SeqCst),
            "issuer-ready channel already taken"
        );
        let handoff = (|| -> anyhow::Result<PhaseTwo> {
            self.census()?;
            let channel = KernelChannel::new(
                self.socket.try_clone()?,
                self.parent.try_clone()?,
                Some(Arc::clone(&self.window)),
            )?;
            Ok(PhaseTwo {
                channel: Box::new(channel),
                transcript: self.confirmation,
                generation: self.facts.generation,
            })
        })();
        if handoff.is_err() {
            self.latch.trip();
        }
        handoff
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
    use crate::service::launch::registration::{Channel, Received};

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
        fn serve(&mut self, _: role4::Served<OwnedFd>) -> bool {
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

    /// Fix 3/3 C2: after handoff every live census requires the quiet registration channel,
    /// not merely an open one. Supervisor traffic on the retained channel refuses the next
    /// census before the kernel checks run and latches the link: drained, the channel is
    /// quiet again and the census still refuses without probing. Traffic arriving during
    /// the kernel checks refuses that same census; a hangup refuses too.
    #[test]
    fn registration_traffic_after_handoff_refuses_and_latches_the_live_census() {
        use rustix::net::{
            AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, recv, send, socketpair,
        };
        let pair = || {
            socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .unwrap()
        };
        let (actor, supervisor) = pair();
        let window = Window::default();
        let latch = Latch::default();
        let kernel = std::cell::Cell::new(0);
        let count = || {
            kernel.set(kernel.get() + 1);
            true
        };
        // The handoff census: a quiet channel and a live kernel.
        latched_census(&latch, actor.as_fd(), &window, count).unwrap();
        assert_eq!(kernel.get(), 1);
        // An unsolicited record after record 9 and the handoff: the socket is still open, so
        // a hangup-only probe passes it.
        send(&supervisor, &[10; 4], SendFlags::empty()).unwrap();
        assert!(
            socket_live(actor.as_fd()),
            "a hangup-only probe misses the record"
        );
        assert_eq!(
            window.channel(actor.as_fd()).ok(),
            Some(Channel::Unsolicited)
        );
        assert!(latched_census(&latch, actor.as_fd(), &window, count).is_err());
        assert!(latch.tripped(), "the refusal latches");
        assert_eq!(kernel.get(), 1, "refused before the kernel checks");
        // Drained, the channel is quiet again; the latched link still refuses unprobed.
        let mut record = [0; 4];
        recv(&actor, &mut record, RecvFlags::DONTWAIT).unwrap();
        assert_eq!(window.channel(actor.as_fd()).unwrap(), Channel::Quiet);
        assert!(latched_census(&latch, actor.as_fd(), &window, count).is_err());
        assert_eq!(kernel.get(), 1);

        // A record that arrives while the kernel checks run refuses that same census.
        let (actor, supervisor) = pair();
        let latch = Latch::default();
        let during = || send(&supervisor, &[10; 4], SendFlags::empty()).is_ok();
        assert!(latched_census(&latch, actor.as_fd(), &window, during).is_err());
        assert!(latch.tripped());

        // A hangup refuses and latches.
        let (actor, supervisor) = pair();
        let latch = Latch::default();
        drop(supervisor);
        assert_eq!(window.channel(actor.as_fd()).unwrap(), Channel::HungUp);
        assert!(latched_census(&latch, actor.as_fd(), &window, || true).is_err());
        assert!(latch.tripped());
    }

    #[test]
    fn the_actor_census_retries_churn_but_never_a_refusal() {
        let gone = |raw| -> anyhow::Error { std::io::Error::from_raw_os_error(raw).into() };
        // The live task reader keeps the OS error of a task that is not there.
        assert!(vanished(&task_text(u32::MAX, "status").unwrap_err()));
        assert!(vanished(&task_text(u32::MAX, "cgroup").unwrap_err()));
        // The roster changes, then a worker vanishes, then one stable census.
        for raw in [libc::ENOENT, libc::ESRCH] {
            let (mut rosters, mut first) = (0, true);
            actor_roster(
                10,
                || {
                    rosters += 1;
                    Ok(if rosters == 1 {
                        vec![10, 11]
                    } else {
                        vec![10, 11, 12]
                    })
                },
                |tid| {
                    if tid == 12 && std::mem::take(&mut first) {
                        return Err(gone(raw));
                    }
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(rosters, 2 + 1 + 2, "three whole attempts");
        }
        // A refused profile, a vanished main task and a worker's other procfs error each
        // stop attempt 1, even while the roster keeps churning.
        let refused = |fails: u32, error: &dyn Fn() -> anyhow::Error| {
            let mut rosters = 0;
            let refused = actor_roster(
                10,
                || {
                    rosters += 1;
                    Ok(if rosters % 2 == 1 {
                        vec![10, 11]
                    } else {
                        vec![10, 11, 12]
                    })
                },
                |tid| if tid == fails { Err(error()) } else { Ok(()) },
            );
            assert!(refused.unwrap_err().downcast_ref::<Churn>().is_none());
            assert_eq!(rosters, 1, "no retry");
        };
        let profile = || actor_task("", "", (1000, 1000), 1, "/system.slice/arxd.service");
        for tid in [10, 11] {
            refused(tid, &|| profile().unwrap_err());
        }
        refused(10, &|| gone(libc::ENOENT));
        refused(10, &|| gone(libc::ESRCH));
        refused(11, &|| gone(libc::EACCES));
        // A main task missing from either read is no churn, whatever else changed.
        for (reads, expected) in [
            (vec![vec![11, 12]], (1, 0)),
            (vec![vec![10, 11], vec![11, 12]], (2, 2)),
        ] {
            let (mut rosters, mut tasks) = (0, 0);
            let refused = actor_roster(
                10,
                || {
                    rosters += 1;
                    Ok(reads.get(rosters - 1).unwrap_or(&vec![10, 11]).clone())
                },
                |_| {
                    tasks += 1;
                    Ok(())
                },
            );
            assert!(refused.unwrap_err().downcast_ref::<Churn>().is_none());
            assert_eq!((rosters, tasks), expected, "no retry");
        }
        // Persistent churn fails closed after eight whole attempts.
        let mut rosters = 0;
        let churn = actor_roster(
            10,
            || {
                rosters += 1;
                Ok(if rosters % 2 == 1 {
                    vec![10]
                } else {
                    vec![10, 11]
                })
            },
            |_| Ok(()),
        );
        assert!(churn.unwrap_err().downcast_ref::<Churn>().is_some());
        assert_eq!(rosters, 2 * 8);
    }

    #[test]
    fn actor_census_accepts_only_the_awaited_challenge() {
        use crate::service::launch::issuer_ready::{Channel as _, kernel::census_pair};

        let (actor, _reader, supervisor, window) = census_pair();
        let latch = Latch::default();
        net::send(&supervisor, b"early", &[]).unwrap();
        assert!(latched_census(&latch, actor.as_fd(), &window, || true).is_err());
        assert!(latch.tripped());

        let (actor, mut reader, supervisor, window) = census_pair();
        let latch = Latch::default();
        let census = || latched_census(&latch, actor.as_fd(), &window, || true);
        reader.quiet().unwrap();
        // The supervisor can queue record 10 before the actor finishes reading Enrolled.
        net::send(&supervisor, b"ten", &[]).unwrap();
        reader.expect_challenge();
        census().unwrap();
        assert!(!latch.tripped());
        let cutoff = reader.now_ms().unwrap() + 5_000;
        assert_eq!(reader.receive(cutoff).unwrap().bytes, b"ten");
        census().unwrap();
        reader.send(b"eleven").unwrap();
        net::send(&supervisor, b"duplicate", &[]).unwrap();
        assert!(census().is_err(), "the reply must not reopen the window");
        assert!(latch.tripped());

        let (actor, mut reader, supervisor, window) = census_pair();
        let latch = Latch::default();
        reader.expect_challenge();
        net::send(&supervisor, b"ten", &[]).unwrap();
        drop(supervisor);
        assert!(latched_census(&latch, actor.as_fd(), &window, || true).is_err());
        assert!(latch.tripped());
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
