//! Linux glue of the ADR 0101 M1 launch (D2-2 C2): the main TID's slot kernel, the sealed
//! deployment-bound placement and the supervisor side of the nine-record registration over
//! the root-only `launch.sock`.
//!
//! The production gate stays closed (`unix::bootstrap::require_actor_launch` refuses and
//! `Entry::launch_eligible` is constant `false`), so production never reaches this module's
//! slot or registration; only a `#[cfg(test)]` entry can open the slot. Every kernel path
//! here is **unverified on real hardware**.
#![forbid(unsafe_code)]

use crate::{
    service::{
        exec_monitor::{ExecMonitor, MonitorState},
        launch::{
            LaunchPins,
            actor_leaf::{
                self, ActorTree, CgroupTree, DelegatedActorLeaf, PreparedActorLeaf,
                kernel::KernelTree,
            },
            closure::ATTESTOR_ARGV,
            controller::{self, LaunchPort, SlotKernel, Spawned},
            eligibility::{EligibilitySink, EligibilitySource, Slot, encode},
            registration::{CellIdentity, Point, Received, Side},
        },
        launch_uapi::{CellKind, SealedCell},
        release_manifest::Verified,
        unix::bootstrap::LaunchSlot,
    },
    vm::{
        Id,
        linux_cgroup_spawn::{
            Access, RemapEntry, RemapPlan, SpawnOutcome,
            native::{CgroupLeaf, Child, PreparedExec, UncertainSpawn, spawn},
        },
    },
};
use anyhow::{Context, Result, bail, ensure};
use arxcovo_b1::{
    net,
    protocol::{self, Activation, CLOCK_MONOTONIC, Digest, Kind, Nonce},
};
use rustix::{
    fs::{self, AtFlags, Mode, OFlags, StatxFlags},
    net::{RecvFlags, sockopt},
    process::{PidfdFlags, getpid, pidfd_open},
};
use std::{
    ffi::CString,
    fs::File,
    io::Read,
    os::fd::{AsFd, OwnedFd},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

/// The one registration window, from the claim's reply to the authenticated record 9.
const REGISTRATION_WINDOW: Duration = Duration::from_secs(10);
const DRAIN_WINDOW: Duration = Duration::from_secs(5);
const NAMESPACES: [&str; 4] = ["pid", "user", "cgroup", "mnt"];

/// The main TID's exec monitor, armed before the first ordinary clone of an eligible
/// activation. Its duplicate is record 8's first descriptor.
static MAIN_MONITOR: OnceLock<ExecMonitor> = OnceLock::new();
/// The published port of an eligible activation's slot. `None` in every production
/// activation.
static PORT: OnceLock<LaunchPort<Placement, Child>> = OnceLock::new();

/// The installed slot's port, if this activation is eligible. Production: always `None`.
pub(crate) fn installed_launch_port() -> Option<&'static LaunchPort<Placement, Child>> {
    PORT.get()
}

/// Arms the main TID's monitor. `false` on any denial; readiness never waits on perf.
pub(crate) fn arm_main_monitor() -> bool {
    ExecMonitor::arm_current_thread().is_ok_and(|monitor| MAIN_MONITOR.set(monitor).is_ok())
}

/// The sealed eligibility snapshot: sole writer, and the in-process source of censuses.
struct Snapshot {
    cell: Arc<SealedCell>,
    main: u32,
    pidfd: OwnedFd,
}

impl EligibilitySink for Arc<Snapshot> {
    fn commit(&self, word: u64) -> Result<()> {
        self.cell.store(word);
        Ok(())
    }
}

impl EligibilitySource for Snapshot {
    fn word(&self) -> Option<u64> {
        Some(self.cell.load())
    }
    fn main(&self) -> u32 {
        self.main
    }
    fn main_live(&self) -> bool {
        net::pidfd_live(&self.pidfd)
    }
}

/// Builds the eligible slot on the single main TID before the first clone: the sealed
/// `DONTFORK` snapshot, the slot, and the published port.
///
/// # Errors
///
/// The snapshot or slot cannot be created, or a port was already published.
pub(crate) fn launch_slot(main: rustix::process::Pid) -> Result<LaunchSlot> {
    let initial = encode(crate::service::launch::eligibility::Snapshot {
        revision: 1,
        state: crate::service::launch::eligibility::State::Closed,
    })
    .context("initial eligibility")?;
    let snapshot = Arc::new(Snapshot {
        cell: Arc::new(SealedCell::create(CellKind::Eligibility, initial)?),
        main: main.as_raw_nonzero().get().cast_unsigned(),
        pidfd: pidfd_open(main, PidfdFlags::NONBLOCK)?,
    });
    let mut slot = Slot::open(snapshot, true)?;
    let (port, guard, queue) = controller::channel();
    PORT.set(port)
        .map_err(|_| anyhow::anyhow!("launch port already published"))?;
    Ok(LaunchSlot {
        serve: Box::new(move || controller::serve_slot(&mut MainSlot, &mut slot, &queue)),
        finish: Box::new(move |code| guard.finish(code)),
    })
}

/// A sealed deployment-bound placement: the held root-only leaf, its spawn handle, the held
/// B1 image checked against its full asset pin, and the stage pins. Only [`Placement::seal`]
/// creates one; a request carries nothing else.
pub(crate) struct Placement {
    leaf: PreparedActorLeaf<OwnedFd>,
    cgroup: CgroupLeaf,
    b1: File,
    pins: LaunchPins,
    release: Verified,
    installation: Id,
    owner: (u32, u32),
}

impl Placement {
    /// Seals a placement after checking the held B1 image against `pins` (length, SHA-256,
    /// fs-verity), the stage pins against the verified release, and the leaf as unborn.
    ///
    /// # Errors
    ///
    /// Any mismatch.
    pub(crate) fn seal(
        leaf: PreparedActorLeaf<OwnedFd>,
        b1: File,
        pins: LaunchPins,
        release: Verified,
        installation: Id,
        owner: (u32, u32),
    ) -> Result<Self> {
        ensure!(pins.matches_release(&release.manifest), "stage pins");
        check_b1_image(&b1, &pins)?;
        leaf.verify_unborn(&KernelTree)
            .map_err(|r| anyhow::anyhow!("actor leaf: {r:?}"))?;
        let cgroup = CgroupLeaf::new(leaf.process().try_clone()?)?;
        Ok(Self {
            leaf,
            cgroup,
            b1,
            pins,
            release,
            installation,
            owner,
        })
    }
}

/// Reads a whole held image from offset 0 without moving any shared file offset.
fn read_all(file: &File, limit: u64) -> Result<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let mut bytes = Vec::new();
    let mut chunk = vec![0_u8; 64 * 1024];
    loop {
        let read = file.read_at(&mut chunk, bytes.len() as u64)?;
        if read == 0 {
            return Ok(bytes);
        }
        bytes.extend_from_slice(&chunk[..read]);
        ensure!(bytes.len() as u64 <= limit, "image bound");
    }
}

fn check_b1_image(b1: &File, pins: &LaunchPins) -> Result<()> {
    let st = fs::fstat(b1)?;
    ensure!(
        fs::FileType::from_raw_mode(st.st_mode) == fs::FileType::RegularFile
            && st.st_uid == 0
            && st.st_nlink == 1
            && st.st_mode & 0o6022 == 0
            && u64::try_from(st.st_size)? == pins.b1_attestor.length,
        "B1 image metadata"
    );
    let bytes = read_all(b1, protocol::IMAGE_MAX)?;
    arxcovo_b1::elf::static_pie(&bytes).map_err(|e| anyhow::anyhow!("B1 shape: {e:?}"))?;
    ensure!(
        protocol::sha256(&bytes) == pins.b1_attestor.sha256,
        "B1 digest"
    );
    ensure!(
        crate::vm::measure_verity(b1) == Some(pins.b1_attestor.verity_sha256),
        "B1 fs-verity"
    );
    Ok(())
}

/// A born B1 with its birth pidfd and the placement it was born into.
pub(crate) type Born = controller::Claimed<Placement, Child>;

/// The main TID's slot kernel.
pub(crate) struct MainSlot;

fn reap(child: &mut Child, tree: &ActorTree<OwnedFd>) -> Result<()> {
    actor_leaf::kill(&KernelTree, tree).map_err(|r| anyhow::anyhow!("kill: {r:?}"))?;
    let until = Instant::now() + DRAIN_WINDOW;
    child.wait(until)?;
    while Instant::now() < until {
        if actor_leaf::drained(&KernelTree, tree).map_err(|r| anyhow::anyhow!("{r:?}"))? {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    bail!("actor subtree not drained")
}

impl SlotKernel for MainSlot {
    type Placement = Placement;
    type Child = Child;
    type Unknown = UncertainSpawn;

    fn rewalk(&mut self, p: &Placement) -> Result<()> {
        p.leaf
            .verify_unborn(&KernelTree)
            .map_err(|r| anyhow::anyhow!("actor leaf: {r:?}"))?;
        check_b1_image(&p.b1, &p.pins)
    }

    fn spawn(&mut self, p: &Placement) -> Spawned<Child, UncertainSpawn> {
        let Ok(exec) = attestor_exec(&p.b1) else {
            return Spawned::NeverCreated;
        };
        let mut attempt: Id = [0; 16];
        if rustix::rand::getrandom(&mut attempt, rustix::rand::GetRandomFlags::empty()).is_err() {
            return Spawned::NeverCreated;
        }
        match spawn(&p.cgroup, &exec, attempt) {
            SpawnOutcome::Created(child) => Spawned::Born(child),
            SpawnOutcome::NeverCreated { .. } => Spawned::NeverCreated,
            SpawnOutcome::Unknown(unknown) => Spawned::Unknown(unknown),
        }
    }

    fn strip_p8(&mut self) -> Result<()> {
        crate::service::unix::bootstrap::close_main_slot()
    }

    fn verify_roster(&mut self) -> Result<()> {
        crate::service::unix::bootstrap::verify_closed_roster()
    }

    fn drain(
        &mut self,
        p: Placement,
        child: Option<Child>,
        unknown: Option<UncertainSpawn>,
    ) -> Result<()> {
        if let Some(mut child) = child {
            return reap(&mut child, p.leaf.tree());
        }
        // An uncertain spawn keeps its optional pidfd until the subtree is killed.
        actor_leaf::kill(&KernelTree, p.leaf.tree()).map_err(|r| anyhow::anyhow!("kill: {r:?}"))?;
        drop(unknown);
        ensure!(
            actor_leaf::drained(&KernelTree, p.leaf.tree())
                .map_err(|r| anyhow::anyhow!("{r:?}"))?,
            "actor subtree not drained"
        );
        Ok(())
    }
}

fn attestor_exec(b1: &File) -> Result<PreparedExec> {
    let null = |flags| fs::open("/dev/null", flags | OFlags::CLOEXEC, Mode::empty());
    let (input, output, error) = (
        null(OFlags::RDONLY)?,
        null(OFlags::WRONLY)?,
        null(OFlags::WRONLY)?,
    );
    let plan = RemapPlan::new(&[
        RemapEntry {
            destination: 0,
            access: Access::Read,
        },
        RemapEntry {
            destination: 1,
            access: Access::Write,
        },
        RemapEntry {
            destination: 2,
            access: Access::Write,
        },
    ])?;
    let argv = ATTESTOR_ARGV
        .iter()
        .map(|arg| CString::new(*arg))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(PreparedExec::new(
        b1.as_fd(),
        argv,
        Vec::new(),
        &plan,
        &[input.as_fd(), output.as_fd(), error.as_fd()],
    )?)
}

fn own_namespaces() -> Result<[(u64, u64); 4]> {
    let mut out = [(0, 0); 4];
    for (slot, name) in out.iter_mut().zip(NAMESPACES) {
        let st = fs::stat(format!("/proc/self/ns/{name}"))?;
        *slot = (st.st_dev, st.st_ino);
    }
    Ok(out)
}

fn dev_ino(fd: impl AsFd) -> Result<(u64, u64)> {
    let st = fs::fstat(fd)?;
    Ok((st.st_dev, st.st_ino))
}

fn proc_text(path: &str) -> Result<String> {
    let mut text = String::new();
    File::open(path)?.take(8193).read_to_string(&mut text)?;
    ensure!(text.len() <= 8192, "proc bound");
    Ok(text)
}

fn monotonic_ms() -> Result<u64> {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    u64::try_from(now.tv_sec)?
        .checked_mul(1000)
        .and_then(|ms| ms.checked_add(u64::try_from(now.tv_nsec).ok()? / 1_000_000))
        .context("monotonic clock")
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0_u8; N];
    let filled = rustix::rand::getrandom(&mut bytes, rustix::rand::GetRandomFlags::empty())?;
    ensure!(filled == N && bytes != [0; N], "randomness");
    Ok(bytes)
}

/// What the custody holds at each stage.
enum Custody {
    Prepared(PreparedActorLeaf<OwnedFd>),
    Delegated(DelegatedActorLeaf<OwnedFd>),
    Refused(Box<ActorTree<OwnedFd>>),
    Gone,
}

/// The supervisor side of one registration, holding every original handle. It becomes the
/// [`RegisteredPair`](crate::service::launch::registration::RegisteredPair)'s side.
pub(crate) struct Registration {
    connection: OwnedFd,
    peer: OwnedFd,
    child: Child,
    custody: Custody,
    activation: Activation,
    pins: LaunchPins,
    b1_image: (u64, u64),
    held_arxd: Option<OwnedFd>,
    actor_monitor: Option<ExecMonitor>,
    generation: Option<(SealedCell, OwnedFd, u64)>,
}

impl Registration {
    /// Accepts the one registration connection for `born` on the held `launch.sock`
    /// listener: the peer is the birth child (`SO_PEERCRED` root and its PID,
    /// `SO_PEERPIDFD` the same task as the birth pidfd).
    ///
    /// # Errors
    ///
    /// No such connection before the deadline, or any peer mismatch; the subtree is killed.
    fn accept(listener: &OwnedFd, born: Born) -> Result<Self> {
        let controller::Claimed {
            placement,
            mut child,
        } = born;
        let deadline = monotonic_ms()? + u64::try_from(REGISTRATION_WINDOW.as_millis())?;
        let accepted = (|| -> Result<(OwnedFd, OwnedFd, Activation)> {
            let until = Instant::now() + REGISTRATION_WINDOW;
            let connection = loop {
                match rustix::net::accept_with(listener, rustix::net::SocketFlags::CLOEXEC) {
                    Ok(connection) => break connection,
                    Err(rustix::io::Errno::AGAIN) if Instant::now() < until => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => return Err(error.into()),
                }
            };
            ensure!(
                net::is_unix_seqpacket(&connection),
                "registration socket type"
            );
            ensure!(
                sockopt::socket_passcred(&connection)?,
                "registration SO_PASSCRED"
            );
            let creds = sockopt::socket_peercred(&connection)?;
            ensure!(
                creds.pid == child.pid() && creds.uid.as_raw() == 0,
                "registration peer"
            );
            let peer = net::peer_pidfd(&connection)?;
            ensure!(
                net::pidfd_identity(&peer)? == net::pidfd_identity(child.pidfd())?
                    && net::pidfd_live(child.pidfd()),
                "registration peer task"
            );
            let activation = activation(&placement, &child, deadline)?;
            Ok((connection, peer, activation))
        })();
        match accepted {
            Ok((connection, peer, activation)) => Ok(Self {
                connection,
                peer,
                child,
                b1_image: dev_ino(&placement.b1)?,
                pins: placement.pins,
                custody: Custody::Prepared(placement.leaf),
                activation,
                held_arxd: None,
                actor_monitor: None,
                generation: None,
            }),
            Err(error) => {
                let _ = reap(&mut child, placement.leaf.tree());
                Err(error)
            }
        }
    }

    fn process(&self) -> Option<&OwnedFd> {
        match &self.custody {
            Custody::Prepared(leaf) => Some(leaf.process()),
            Custody::Delegated(leaf) => Some(leaf.process()),
            Custody::Refused(_) | Custody::Gone => None,
        }
    }

    /// The child is the only process and thread of the leaf, and still the birth task.
    fn exclusive(&self) -> Result<()> {
        let process = self.process().context("actor leaf custody")?;
        let pid = format!("{}\n", self.child.pid().as_raw_nonzero());
        for file in ["cgroup.procs", "cgroup.threads"] {
            ensure!(
                KernelTree.read(process, file)? == pid.as_bytes(),
                "actor leaf exclusivity"
            );
        }
        ensure!(
            net::pidfd_live(self.child.pidfd()) && net::pidfd_live(&self.peer),
            "birth task lost"
        );
        Ok(())
    }

    fn monitors_live(&self) -> bool {
        let live = |m: &ExecMonitor| matches!(m.poll_state(), MonitorState::Live);
        MAIN_MONITOR.get().is_some_and(live) && self.actor_monitor.as_ref().is_some_and(live)
    }
}

fn activation(p: &Placement, child: &Child, deadline_ms: u64) -> Result<Activation> {
    let invocation = std::env::var("INVOCATION_ID").context("INVOCATION_ID")?;
    let invocation = protocol::lower_hex::<16>(invocation.as_bytes()).context("INVOCATION_ID")?;
    let boot = protocol::parse_boot_id(proc_text("/proc/sys/kernel/random/boot_id")?.as_bytes())
        .context("boot ID")?;
    let read = |path: &str| -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        File::open(path)?
            .take(protocol::UNIT_MAX as u64 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= protocol::UNIT_MAX, "unit bound");
        Ok(bytes)
    };
    let unit = read(protocol::UNIT_PATH)?;
    let dropin = read(protocol::DROPIN_PATH)?;
    let leaf = fs::statx(
        p.leaf.process(),
        "",
        AtFlags::EMPTY_PATH,
        StatxFlags::INO | StatxFlags::MNT_ID,
    )?;
    let own = getpid().as_raw_nonzero().get().cast_unsigned();
    let exe = fs::open(
        "/proc/self/exe",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut launch_id;
    loop {
        launch_id = random::<16>()?;
        if launch_id != invocation {
            break;
        }
    }
    Ok(Activation {
        launch_id,
        invocation,
        boot,
        installation: p.installation,
        release: p.release.release,
        unit_definition: protocol::unit_definition(
            "arxd.service",
            &unit,
            &[(protocol::DROPIN_PATH, &dropin)],
        ),
        arxd: p.pins.arxd,
        b1: p.pins.b1_attestor.sha256,
        closure: p.pins.launch_closure,
        owner: p.owner,
        supervisor_pid: own,
        child_pid: child.pid().as_raw_nonzero().get().cast_unsigned(),
        clock: CLOCK_MONOTONIC,
        supervisor_start: protocol::stat_start_ticks(&proc_text("/proc/self/stat")?)
            .context("supervisor start")?,
        deadline_ms,
        supervisor_image: dev_ino(&exe)?,
        namespaces: own_namespaces()?,
        leaf: (
            leaf.stx_mnt_id,
            (u64::from(leaf.stx_dev_major) << 32) | u64::from(leaf.stx_dev_minor),
            leaf.stx_ino,
        ),
    })
}

fn image_digest(fd: &OwnedFd) -> Result<Digest> {
    let file = File::from(fd.try_clone()?);
    Ok(protocol::sha256(&read_all(&file, protocol::IMAGE_MAX)?))
}

impl Side for Registration {
    type Fd = OwnedFd;

    fn receive(&mut self, kind: Kind) -> Result<Received<OwnedFd>> {
        let left = self
            .activation
            .deadline_ms
            .checked_sub(monotonic_ms()?)
            .filter(|ms| *ms > 0)
            .context("registration deadline")?;
        sockopt::set_socket_timeout(
            &self.connection,
            sockopt::Timeout::Recv,
            Some(Duration::from_millis(left)),
        )?;
        let m = net::receive(
            &self.connection,
            kind.wire_len(),
            kind.rights(),
            RecvFlags::empty(),
        )
        .map_err(|e| anyhow::anyhow!("record {kind:?}: {e:?}"))?;
        Ok(Received {
            bytes: m.bytes,
            pid: m.credentials.pid.as_raw_nonzero().get().cast_unsigned(),
            uid: m.credentials.uid.as_raw(),
            gid: m.credentials.gid.as_raw(),
            fds: m.fds,
        })
    }

    fn send(&mut self, record: &[u8], fds: &[&OwnedFd]) -> Result<()> {
        let borrowed: Vec<_> = fds.iter().map(|fd| fd.as_fd()).collect();
        Ok(net::send(&self.connection, record, &borrowed)?)
    }

    fn now_ms(&mut self) -> Result<u64> {
        monotonic_ms()
    }

    fn nonce(&mut self) -> Result<Nonce> {
        random::<32>()
    }

    fn activation(&mut self) -> Result<Activation> {
        Ok(self.activation)
    }

    fn supervisor_evidence(&mut self) -> Result<Vec<OwnedFd>> {
        [
            "/proc/self/exe",
            "/proc/self/ns/pid",
            "/proc/self/ns/user",
            "/proc/self/ns/cgroup",
            "/proc/self/ns/mnt",
        ]
        .into_iter()
        .map(|path| {
            Ok(fs::open(
                path,
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )?)
        })
        .collect()
    }

    fn child_start(&mut self) -> Result<u64> {
        // The child is still root and unexecuted here; the live birth pidfd brackets the
        // read, so the PID cannot name another task.
        ensure!(net::pidfd_live(self.child.pidfd()), "birth task lost");
        let pid = self.child.pid().as_raw_nonzero();
        let ticks = protocol::stat_start_ticks(&proc_text(&format!("/proc/{pid}/stat"))?)
            .context("child start")?;
        ensure!(net::pidfd_live(self.child.pidfd()), "birth task lost");
        Ok(ticks)
    }

    fn check_b1(&mut self, fds: Vec<OwnedFd>, a: &Activation) -> Result<()> {
        let [exe, pid, user, cgroup, mnt, arxd]: [OwnedFd; 6] = fds
            .try_into()
            .map_err(|_| anyhow::anyhow!("record 3 rights"))?;
        let own = own_namespaces()?;
        for (fd, want) in [pid, user, cgroup, mnt].iter().zip(own) {
            ensure!(dev_ino(fd)? == want, "B1 namespaces");
        }
        ensure!(
            dev_ino(&exe)? == self.b1_image && image_digest(&exe)? == a.b1,
            "B1 image"
        );
        let st = fs::fstat(&arxd)?;
        ensure!(
            fs::FileType::from_raw_mode(st.st_mode) == fs::FileType::RegularFile
                && st.st_uid == 0
                && st.st_mode & 0o6022 == 0
                && image_digest(&arxd)? == a.arxd
                && a.arxd == self.pins.arxd,
            "held arxd"
        );
        self.held_arxd = Some(arxd);
        Ok(())
    }

    fn check_actor(&mut self, fds: Vec<OwnedFd>, _: &Activation) -> Result<()> {
        let [monitor, exe, pid, user, cgroup, mnt]: [OwnedFd; 6] = fds
            .try_into()
            .map_err(|_| anyhow::anyhow!("record 7 rights"))?;
        let monitor = ExecMonitor::from_received_fd(monitor)
            .map_err(|e| anyhow::anyhow!("actor monitor: {e:?}"))?;
        ensure!(
            matches!(monitor.poll_state(), MonitorState::Live),
            "actor monitor"
        );
        let held = self.held_arxd.as_ref().context("held arxd")?;
        ensure!(dev_ino(&exe)? == dev_ino(held)?, "actor image");
        for (fd, want) in [pid, user, cgroup, mnt].iter().zip(own_namespaces()?) {
            ensure!(dev_ino(fd)? == want, "actor namespaces");
        }
        self.actor_monitor = Some(monitor);
        Ok(())
    }

    fn verify_custody(&mut self, point: Point) -> Result<()> {
        match &self.custody {
            Custody::Prepared(leaf) => leaf
                .verify(&KernelTree)
                .map_err(|r| anyhow::anyhow!("actor leaf at {point:?}: {r:?}"))?,
            _ => bail!("actor leaf custody at {point:?}"),
        }
        self.exclusive()?;
        // The supervisor never sits in the actor leaf.
        let own = proc_text("/proc/self/cgroup")?;
        ensure!(
            !own.trim_end().ends_with("/actor/process"),
            "supervisor placement"
        );
        Ok(())
    }

    fn generation(&mut self) -> Result<(OwnedFd, u64, CellIdentity)> {
        let generation = u64::from_le_bytes(random::<8>()?);
        let cell = SealedCell::create(CellKind::Generation, generation)?;
        let lock = cell.open_read_only()?;
        let reader = cell.open_read_only()?;
        let identity = cell.identity()?;
        self.generation = Some((cell, lock, generation));
        Ok((reader, generation, identity))
    }

    fn supervisor_monitor(&mut self) -> Result<OwnedFd> {
        Ok(MAIN_MONITOR.get().context("main monitor")?.try_clone_fd()?)
    }

    fn delegate(&mut self) -> Result<()> {
        let Custody::Prepared(leaf) = std::mem::replace(&mut self.custody, Custody::Gone) else {
            bail!("actor leaf custody");
        };
        match leaf.delegate_workloads(&KernelTree) {
            Ok(delegated) => {
                self.custody = Custody::Delegated(delegated);
                Ok(())
            }
            Err(refused) => {
                self.custody = Custody::Refused(refused.tree);
                bail!("delegation refused: {:?}", refused.refusal)
            }
        }
    }

    fn final_check(&mut self, deadline_ms: u64) -> Result<()> {
        self.census()?;
        ensure!(monotonic_ms()? < deadline_ms, "registration deadline");
        Ok(())
    }

    fn census(&mut self) -> Result<()> {
        match &self.custody {
            Custody::Delegated(leaf) => leaf
                .verify(&KernelTree)
                .map_err(|r| anyhow::anyhow!("delegated leaf: {r:?}"))?,
            _ => bail!("registered pair custody"),
        }
        self.exclusive()?;
        ensure!(self.monitors_live(), "exec monitor invalidated");
        let (cell, _, generation) = self.generation.as_ref().context("generation")?;
        ensure!(cell.load() == *generation, "generation changed");
        ensure!(
            net::is_unix_seqpacket(&self.connection),
            "registration channel"
        );
        Ok(())
    }

    fn refuse(&mut self) {
        let custody = std::mem::replace(&mut self.custody, Custody::Gone);
        let tree = match &custody {
            Custody::Prepared(leaf) => Some(leaf.tree()),
            Custody::Delegated(leaf) => Some(leaf.tree()),
            Custody::Refused(tree) => Some(tree.as_ref()),
            Custody::Gone => None,
        };
        if let Some(tree) = tree {
            let _ = reap(&mut self.child, tree);
        }
        self.generation = None;
    }
}

/// The one C2 launch: under the listener custodian's lock, binds the root-only
/// `launch.sock`, claims the main TID's slot for `placement`, accepts B1's connection and
/// runs the nine records. The result is only an opaque registered pair; any failure kills
/// and drains the held subtree and retires both listeners under the lock.
///
/// # Errors
///
/// The activation is not eligible (production: always), the claim refused, or any
/// registration failure.
pub(super) fn register_launch(
    custody: &mut super::filesystem::ListenerCustody,
    placement: Placement,
) -> Result<crate::service::launch::registration::RegisteredPair<Registration>> {
    crate::service::unix::bootstrap::require_actor_launch()?;
    let port = installed_launch_port().context("the launch slot is closed")?;
    let listener = custody.bind_registration()?;
    let registered = match port.launch(placement) {
        controller::Reply::Born(born) => Registration::accept(&listener, born)
            .and_then(crate::service::launch::registration::register),
        controller::Reply::Refused => Err(anyhow::anyhow!("launch slot refused")),
    };
    drop(listener);
    if registered.is_err() {
        let _ = custody.retire_registration();
        let _ = custody.retire_leaf();
    }
    registered
}
