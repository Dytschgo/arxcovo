//! Linux glue of the ADR 0101 M1 launch (D2-2 C2): the main TID's slot kernel, the sealed
//! deployment-bound placement and the supervisor side of the nine-record registration over
//! the root-only `launch.sock`.
//!
//! The original main owns the only writable slot. **Unverified on real hardware**.
#![forbid(unsafe_code)]

pub(crate) mod observer;

use super::filesystem::ListenerCustody;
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
            eligibility::{
                self, Binding, EligibilitySink, EligibilitySource, Slot, encode, may_hold_setpcap,
            },
            issuer_ready::kernel::{KernelChannel, Window, channel_intact},
            reap::{self, Exit, Reaper},
            registration::{
                self, CellIdentity, Channel, Point, Received, RegisteredPair, Side, Source,
                mint_launch_id, valid_launch_id,
            },
        },
        launch_uapi::{CellKind, SealedCell},
        linux_test_installed::peer::{
            Churn, Latch, PeerSeen, ROSTER_MAX, Sender, bracketed_roster, check_actor_peer,
            generation::{self, GenerationWriter},
            lock_until,
            registered::{
                MANAGER_BUDGET, PairAuthority, PairFacts, PhaseTwo, manager_confirm,
                manager_cutoff, socket_live,
            },
            retry_churn, supervisor_pins, supervisor_task, unit_cgroup, vanished,
            wire::peer_credentials,
        },
        owner_agreement::{ArxdUnitQuery, ExpectedUnit, QueryRole},
        release_manifest::Verified,
        unix::bootstrap::{LaunchSlot, eligible_main_status, supervisor_status},
    },
    vm::{
        Id,
        linux_cgroup_spawn::{
            Access, RemapEntry, RemapPlan, SpawnOutcome, WaitOutcome,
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
    collections::BTreeSet,
    ffi::CString,
    fs::File,
    io::Read,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

/// The one registration window, from the claim's reply to the authenticated record 9.
const REGISTRATION_WINDOW: Duration = Duration::from_secs(10);
const DRAIN_WINDOW: Duration = Duration::from_secs(5);
/// The bounded drain of a generation revocation (ADR 0101 A.4).
const REVOKE_DRAIN: Duration = Duration::from_secs(2);
/// The idle loss watch's probe interval.
const WATCH_TICK: Duration = Duration::from_millis(100);
/// The idle watch asks the manager once per this many ticks (and on its first round).
const MANAGER_TICKS: u32 = 10;
const NAMESPACES: [&str; 4] = ["pid", "user", "cgroup", "mnt"];

/// The main TID's exec monitor, armed before the first ordinary clone of an eligible
/// activation. Its duplicate is record 8's first descriptor.
static MAIN_MONITOR: OnceLock<ExecMonitor> = OnceLock::new();
/// The published port of an eligible activation's slot.
static PORT: OnceLock<LaunchPort<Placement, Child>> = OnceLock::new();
/// The eligible activation's read-only snapshot source, bound to its activation. Every
/// registration holds this very source.
static SOURCE: OnceLock<Arc<Snapshot>> = OnceLock::new();

/// Serialize stop with a racing claim even while eligibility is in transition.
/// A missing port is ordinary service. A failed close stays fatal on the main TID.
pub(super) fn close_launch_slot() -> bool {
    PORT.get().is_none_or(LaunchPort::close)
}

/// The installed slot's port, if this activation is eligible.
pub(crate) fn installed_launch_port() -> Option<&'static LaunchPort<Placement, Child>> {
    PORT.get().filter(|_| {
        eligibility::bracket(eligibility_source(), |state| {
            Ok(state == eligibility::State::Eligible)
        })
        .unwrap_or(false)
    })
}

/// In-process observers receive only the read interface of the registration source.
pub(crate) fn eligibility_source() -> Option<&'static dyn EligibilitySource> {
    SOURCE.get().map(|s| s.as_ref() as &dyn EligibilitySource)
}

/// Export a new read-only description, never the controller's writable description.
fn eligibility_reader() -> Result<Option<(OwnedFd, Binding)>> {
    SOURCE
        .get()
        .map(|s| Ok((s.cell.open_read_only()?, s.binding)))
        .transpose()
}

/// Arms the main TID's monitor. `false` on any denial; readiness never waits on perf.
pub(crate) fn arm_main_monitor() -> bool {
    ExecMonitor::arm_current_thread().is_ok_and(|monitor| MAIN_MONITOR.set(monitor).is_ok())
}

/// The sealed eligibility snapshot: sole writer, and the in-process source of censuses,
/// bound to the activation's invocation, boot, unit revision and original main start ticks.
struct Snapshot {
    cell: Arc<SealedCell>,
    main: u32,
    pidfd: OwnedFd,
    binding: Binding,
    release: Verified,
    environment: Option<Digest>,
}

/// The release checked before ordinary startup and the environment row
/// observed on the original main thread. Unknown evidence never qualifies.
pub(super) fn shipping_profile() -> Result<(Verified, Digest)> {
    let source = SOURCE.get().context("missing launch source")?;
    ensure!(
        source.main_live()
            && source.binding.invocation == invocation()?
            && source.binding.boot == boot_id()?
            && source.binding.unit_revision == unit_revision()?,
        "activation binding changed"
    );
    eligibility::bracket(Some(source.as_ref()), |state| {
        ensure!(state == eligibility::State::Closed, "launch still open");
        let environment = source.environment.context("missing manager profile")?;
        ensure!(
            super::shipping_record::environment() == Some(environment),
            "manager profile changed"
        );
        Ok((source.release, environment))
    })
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
        net::pidfd_live(&self.pidfd) && own_start_ticks().ok() == Some(self.binding.main_start)
    }
    fn binding(&self) -> Option<Binding> {
        Some(self.binding)
    }
}

/// The manager's `INVOCATION_ID` for this service activation.
fn invocation() -> Result<Id> {
    let invocation = std::env::var("INVOCATION_ID").context("INVOCATION_ID")?;
    protocol::lower_hex::<16>(invocation.as_bytes()).context("INVOCATION_ID")
}

fn boot_id() -> Result<Id> {
    protocol::parse_boot_id(proc_text("/proc/sys/kernel/random/boot_id")?.as_bytes())
        .context("boot ID")
}

fn own_start_ticks() -> Result<u64> {
    protocol::stat_start_ticks(&proc_text("/proc/self/stat")?).context("supervisor start")
}

/// The unit revision: the digest of the `arxd.service` fragment and its drop-in, the same
/// bytes B1 reads and the activation's `unit_definition` names.
fn unit_revision() -> Result<Digest> {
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
    Ok(protocol::unit_definition(
        "arxd.service",
        &unit,
        &[(protocol::DROPIN_PATH, &dropin)],
    ))
}

/// Builds the eligible slot on the single main TID before the first clone: the sealed
/// `DONTFORK` snapshot bound to the boot, invocation, original main start and the unit
/// revision read now, the slot, and the published port.
///
/// # Errors
///
/// The snapshot or slot cannot be created, or a port was already published.
pub(crate) fn launch_slot(main: rustix::process::Pid, release: Verified) -> Result<LaunchSlot> {
    let initial = encode(crate::service::launch::eligibility::Snapshot {
        revision: 1,
        state: crate::service::launch::eligibility::State::Closed,
    })
    .context("initial eligibility")?;
    // The original main TID is the process's first task, so its start is the process's.
    ensure!(main == getpid(), "launch slot off the original main TID");
    let snapshot = Arc::new(Snapshot {
        release,
        environment: super::shipping_record::environment(),
        cell: Arc::new(SealedCell::create(CellKind::Eligibility, initial)?),
        main: main.as_raw_nonzero().get().cast_unsigned(),
        pidfd: pidfd_open(main, PidfdFlags::NONBLOCK)?,
        binding: Binding {
            invocation: invocation()?,
            boot: boot_id()?,
            unit_revision: unit_revision()?,
            main_start: own_start_ticks()?,
        },
    });
    SOURCE
        .set(snapshot.clone())
        .map_err(|_| anyhow::anyhow!("eligibility source already published"))?;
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
    /// The manager invocation the launch ID must differ from.
    invocation: Id,
}

impl Placement {
    /// Resolve the service cgroup already grounded at entry. The fixed
    /// supervisor leaf and the post-birth manager check must agree.
    pub(super) fn installed(pins: LaunchPins, installation: Id, owner: (u32, u32)) -> Result<Self> {
        use crate::service::release_manifest::{self, Binary};
        let release = release_manifest::verify_running_arxd()?;
        ensure!(
            release == SOURCE.get().context("missing launch source")?.release
                && pins.matches_release(&release.manifest),
            "release launch pins"
        );
        let directory = fs::openat2(
            fs::CWD,
            release_manifest::LIBEXEC,
            OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
            fs::ResolveFlags::NO_SYMLINKS,
        )?;
        let b1 = fs::openat2(
            &directory,
            Binary::B1.name(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY,
            Mode::empty(),
            fs::ResolveFlags::BENEATH | fs::ResolveFlags::NO_XDEV | fs::ResolveFlags::NO_SYMLINKS,
        )?;
        let unit = unit_cgroup(&proc_text("/proc/self/cgroup")?, "supervisor")
            .and_then(|path| actor_leaf::UnitCgroup::parse(&path))
            .context("service cgroup")?;
        let leaf = actor_leaf::prepare(&KernelTree, &unit, owner)
            .map_err(|r| anyhow::anyhow!("actor leaf: {r:?}"))?;
        Self::seal(leaf, b1.into(), pins, release, installation, owner)
    }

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
            invocation: invocation()?,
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

/// The live kernel of one [`reap::reap`].
struct Reaping<'a> {
    tree: &'a ActorTree<OwnedFd>,
    /// What a receipt is owed for: the born child, an uncertain spawn's pidfd (`None` when
    /// it returned none), or nothing for a spawn the kernel never created.
    owed: Owed<'a>,
    start: Instant,
}

enum Owed<'a> {
    Born(&'a mut Child),
    Uncertain(Option<BorrowedFd<'a>>),
    Nothing,
}

impl Reaper for Reaping<'_> {
    fn kill(&mut self) -> Result<()> {
        actor_leaf::kill(&KernelTree, self.tree).map_err(|r| anyhow::anyhow!("kill: {r:?}"))
    }

    fn wait(&mut self) -> Result<Option<Exit>> {
        use rustix::process::{WaitId, WaitIdOptions, waitid};
        Ok(Some(match &mut self.owed {
            Owed::Born(child) => match child.wait(Instant::now() + Duration::from_millis(50))? {
                WaitOutcome::Pending => Exit::Pending,
                WaitOutcome::Exited(_) | WaitOutcome::Killed(_) | WaitOutcome::Dumped(_) => {
                    Exit::Terminal
                }
                WaitOutcome::LostCustody => Exit::Lost,
                WaitOutcome::NeverCreated | WaitOutcome::Unknown => Exit::Unknown,
            },
            Owed::Uncertain(None) => return Ok(None),
            Owed::Uncertain(Some(pidfd)) => {
                match waitid(
                    WaitId::PidFd(*pidfd),
                    WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
                ) {
                    Ok(None) | Err(rustix::io::Errno::INTR) => Exit::Pending,
                    Ok(Some(_)) => Exit::Terminal,
                    Err(rustix::io::Errno::CHILD) => Exit::Lost,
                    Err(error) => return Err(error.into()),
                }
            }
            // The kernel never created a child: no receipt is owed, only the drain.
            Owed::Nothing => Exit::Terminal,
        }))
    }

    fn drained(&mut self) -> Result<bool> {
        actor_leaf::drained(&KernelTree, self.tree).map_err(|r| anyhow::anyhow!("{r:?}"))
    }

    fn now_ms(&mut self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn pause(&mut self) {
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn reap_held(tree: &ActorTree<OwnedFd>, owed: Owed<'_>) -> Result<()> {
    let window = u64::try_from(DRAIN_WINDOW.as_millis())?;
    reap::reap(
        &mut Reaping {
            tree,
            owed,
            start: Instant::now(),
        },
        window,
    )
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
        // The one launch ID, minted before the spawn: the child carries it as its attempt
        // and the activation must repeat it.
        let Ok(attempt) = mint_launch_id(random::<16>, &p.invocation) else {
            return Spawned::NeverCreated;
        };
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
        crate::service::unix::bootstrap::verify_stripped_roster()
    }

    fn drain(
        &mut self,
        p: Placement,
        child: Option<Child>,
        unknown: Option<UncertainSpawn>,
    ) -> Result<()> {
        if let Some(mut child) = child {
            return reap_held(p.leaf.tree(), Owed::Born(&mut child));
        }
        // An uncertain spawn keeps its optional pidfd until the subtree is killed and the
        // pidfd has yielded a receipt; without a pidfd the outcome stays unresolved.
        let owed = match &unknown {
            Some(unknown) => Owed::Uncertain(unknown.pidfd.as_ref().map(AsFd::as_fd)),
            None => Owed::Nothing,
        };
        reap_held(p.leaf.tree(), owed)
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

/// `pid` is the only process of its cgroup v2 leaf. The leaf is a plain `domain`, where the
/// kernel lists every thread under a process of the same `cgroup.procs`, and that file names
/// exactly `pid` both before and after the thread roster was read. `single_thread` also
/// requires `pid` to be the only thread; otherwise the roster is 1 to [`ROSTER_MAX`] unique
/// canonical thread IDs that include `pid`.
fn leaf_exclusive(
    kind: &[u8],
    procs_before: &[u8],
    threads: &[u8],
    procs_after: &[u8],
    pid: u32,
    single_thread: bool,
) -> Result<()> {
    ensure!(kind == b"domain\n", "actor leaf type");
    let alone = format!("{pid}\n");
    ensure!(
        pid != 0 && procs_before == alone.as_bytes() && procs_after == alone.as_bytes(),
        "actor leaf exclusivity"
    );
    if single_thread {
        ensure!(threads == alone.as_bytes(), "actor leaf single thread");
        return Ok(());
    }
    let roster = std::str::from_utf8(threads)?
        .strip_suffix('\n')
        .context("actor leaf thread roster")?;
    let mut tids = BTreeSet::new();
    for line in roster.split('\n') {
        ensure!(
            line.bytes().all(|b| b.is_ascii_digit()) && !line.starts_with('0'),
            "actor leaf thread ID"
        );
        ensure!(tids.insert(line.parse::<u32>()?), "actor leaf thread twice");
        ensure!(tids.len() <= ROSTER_MAX, "actor leaf thread bound");
    }
    ensure!(tids.contains(&pid), "actor leaf main thread");
    Ok(())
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

/// The supervisor side of one registration, holding every original handle and the single
/// listener custodian (its installation lock and both name pins). It becomes the
/// [`RegisteredPair`](crate::service::launch::registration::RegisteredPair)'s side, so the
/// pair's cleanup retires `launch.sock` under that lock on success and refusal alike.
pub(crate) struct Registration {
    custody: Arc<Mutex<ListenerCustody>>,
    connection: OwnedFd,
    /// Closed throughout Phase 1, then shared with the pair's watch and Phase 2 reader.
    window: Arc<Window>,
    /// The held `launch.sock` listener, until registration completes.
    listener: Option<OwnedFd>,
    source: Arc<Snapshot>,
    peer: OwnedFd,
    child: Child,
    leaf: Custody,
    activation: Activation,
    pins: LaunchPins,
    b1_image: (u64, u64),
    held_arxd: Option<OwnedFd>,
    actor_monitor: Option<ExecMonitor>,
    generation: Option<Arc<GenerationWriter>>,
}

/// Everything an accept proves, built before any handle is moved into a [`Registration`].
struct Accepted {
    connection: OwnedFd,
    peer: OwnedFd,
    activation: Activation,
    source: Arc<Snapshot>,
    b1_image: (u64, u64),
}

/// Retires both listener names under the custodian's lock; neither failure is swallowed.
/// The registration listener is closed. The route closes its description on retirement.
fn retire_listeners(custody: &Mutex<ListenerCustody>) -> Result<()> {
    let mut custody = lock_until(custody, Instant::now() + DRAIN_WINDOW)?;
    let registration = custody
        .retire_registration()
        .context("launch.sock retirement");
    let leaf = custody.retire_leaf().context("actor.sock retirement");
    reap::join([registration, leaf])
}

impl Registration {
    /// Accepts the one registration connection for `born` on the held `launch.sock`
    /// listener: the peer is the birth child (`SO_PEERCRED` root and its PID,
    /// `SO_PEERPIDFD` the same task as the birth pidfd).
    ///
    /// Every fallible step after the claim, the held B1 image's metadata included, runs
    /// under one cleanup guard ([`reap::settle`]); the registration is then built
    /// infallibly, so no error can drop the birth handle unreaped.
    ///
    /// # Errors
    ///
    /// No such connection before the deadline, or any peer or metadata failure; the subtree
    /// is killed, its reap required and both listener names retired, and any cleanup
    /// failure is attached.
    fn accept(custody: Arc<Mutex<ListenerCustody>>, listener: OwnedFd, born: Born) -> Result<Self> {
        let controller::Claimed {
            placement,
            mut child,
        } = born;
        let mut listener = Some(listener);
        let accepted = (|| -> Result<Accepted> {
            let listener = listener.as_ref().context("registration listener")?;
            let source = SOURCE.get().context("eligibility source")?.clone();
            let deadline = monotonic_ms()? + u64::try_from(REGISTRATION_WINDOW.as_millis())?;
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
            let b1_image = dev_ino(&placement.b1)?;
            Ok(Accepted {
                connection,
                peer,
                activation,
                source,
                b1_image,
            })
        })();
        let accepted = reap::settle(accepted, || {
            drop(listener.take());
            let reaped = reap_held(placement.leaf.tree(), Owed::Born(&mut child));
            reap::join([reaped, retire_listeners(&custody)])
        })?;
        Ok(Self {
            custody,
            connection: accepted.connection,
            window: Arc::default(),
            listener,
            source: accepted.source,
            peer: accepted.peer,
            child,
            b1_image: accepted.b1_image,
            pins: placement.pins,
            leaf: Custody::Prepared(placement.leaf),
            activation: accepted.activation,
            held_arxd: None,
            actor_monitor: None,
            generation: None,
        })
    }

    fn process(&self) -> Option<&OwnedFd> {
        match &self.leaf {
            Custody::Prepared(leaf) => Some(leaf.process()),
            Custody::Delegated(leaf) => Some(leaf.process()),
            Custody::Refused(_) | Custody::Gone => None,
        }
    }

    /// The child is the only process of the leaf, and still the birth task. With
    /// `single_thread` (every check until registration completes) it is also the leaf's only
    /// thread; afterwards the actor's own bounded threads are allowed ([`leaf_exclusive`]).
    fn exclusive(&self, single_thread: bool) -> Result<()> {
        let process = self.process().context("actor leaf custody")?;
        let read = |file| KernelTree.read(process, file);
        // The process roster is read on both sides of the thread roster, in this order.
        let kind = read("cgroup.type")?;
        let before = read("cgroup.procs")?;
        let threads = read("cgroup.threads")?;
        let after = read("cgroup.procs")?;
        let pid = self.child.pid().as_raw_nonzero().get().cast_unsigned();
        leaf_exclusive(&kind, &before, &threads, &after, pid, single_thread)?;
        ensure!(
            net::pidfd_live(self.child.pidfd()) && net::pidfd_live(&self.peer),
            "birth task lost"
        );
        Ok(())
    }

    /// The registered pair's side census, with [`Self::exclusive`]'s thread rule.
    fn census_with(&self, single_thread: bool) -> Result<()> {
        match &self.leaf {
            Custody::Delegated(leaf) => leaf
                .verify(&KernelTree)
                .map_err(|r| anyhow::anyhow!("delegated leaf: {r:?}"))?,
            _ => bail!("registered pair custody"),
        }
        self.exclusive(single_thread)?;
        ensure!(self.monitors_live(), "exec monitor invalidated");
        ensure!(
            self.generation.as_ref().context("generation")?.live(),
            "generation not live"
        );
        ensure!(
            net::is_unix_seqpacket(&self.connection),
            "registration channel"
        );
        Ok(())
    }

    fn monitors_live(&self) -> bool {
        let live = |m: &ExecMonitor| matches!(m.poll_state(), MonitorState::Live);
        MAIN_MONITOR.get().is_some_and(live) && self.actor_monitor.as_ref().is_some_and(live)
    }
}

fn activation(p: &Placement, child: &Child, deadline_ms: u64) -> Result<Activation> {
    let invocation = invocation()?;
    ensure!(invocation == p.invocation, "INVOCATION_ID changed");
    let boot = boot_id()?;
    // Registration refuses a revision other than the one the slot was created under.
    let unit_definition = unit_revision()?;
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
    // The launch ID was minted before the spawn and travels with the birth child.
    let launch_id = child.attempt();
    ensure!(valid_launch_id(&launch_id, &invocation), "launch ID");
    Ok(Activation {
        launch_id,
        invocation,
        boot,
        installation: p.installation,
        release: p.release.release,
        unit_definition,
        arxd: p.pins.arxd,
        b1: p.pins.b1_attestor.sha256,
        closure: p.pins.launch_closure,
        owner: p.owner,
        supervisor_pid: own,
        child_pid: child.pid().as_raw_nonzero().get().cast_unsigned(),
        clock: CLOCK_MONOTONIC,
        supervisor_start: own_start_ticks()?,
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

fn registration_channel(
    listener: Option<&OwnedFd>,
    connection: BorrowedFd<'_>,
    window: &Window,
) -> Result<Channel> {
    if let Some(listener) = listener
        && net::pending_connection(listener)?
    {
        return Ok(Channel::Duplicate);
    }
    Ok(window.channel(connection)?)
}

impl Side for Registration {
    type Fd = OwnedFd;

    fn birth_launch_id(&self) -> [u8; 16] {
        self.child.attempt()
    }

    fn source(&self) -> Source {
        self.source.clone()
    }

    fn channel(&mut self) -> Result<Channel> {
        registration_channel(
            self.listener.as_ref(),
            self.connection.as_fd(),
            &self.window,
        )
    }

    /// Closes the held `launch.sock` listener, then retires its name under the custodian's
    /// lock: revalidated, unlinked only on an exact match and its parents synced. A
    /// registered pair leaves no name behind, so the next activation can bind again.
    fn retire_listener(&mut self) -> Result<()> {
        self.listener = None;
        lock_until(&self.custody, Instant::now() + DRAIN_WINDOW)?.retire_registration()
    }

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
        match &self.leaf {
            Custody::Prepared(leaf) => leaf
                .verify(&KernelTree)
                .map_err(|r| anyhow::anyhow!("actor leaf at {point:?}: {r:?}"))?,
            _ => bail!("actor leaf custody at {point:?}"),
        }
        self.exclusive(true)?;
        // The supervisor never sits in the actor leaf.
        let own = proc_text("/proc/self/cgroup")?;
        ensure!(
            !own.trim_end().ends_with("/actor/process"),
            "supervisor placement"
        );
        Ok(())
    }

    fn generation(&mut self) -> Result<(OwnedFd, u64, CellIdentity)> {
        let generation = loop {
            let candidate = u64::from_le_bytes(random::<8>()?);
            if generation::carried(candidate) {
                break candidate;
            }
        };
        let (writer, reader) = GenerationWriter::create(generation)?;
        let identity = writer.identity()?;
        self.generation = Some(Arc::new(writer));
        Ok((reader, generation, identity))
    }

    fn supervisor_monitor(&mut self) -> Result<OwnedFd> {
        Ok(MAIN_MONITOR.get().context("main monitor")?.try_clone_fd()?)
    }

    fn delegate(&mut self) -> Result<()> {
        let Custody::Prepared(leaf) = std::mem::replace(&mut self.leaf, Custody::Gone) else {
            bail!("actor leaf custody");
        };
        match leaf.delegate_workloads(&KernelTree) {
            Ok(delegated) => {
                self.leaf = Custody::Delegated(delegated);
                Ok(())
            }
            Err(refused) => {
                self.leaf = Custody::Refused(refused.tree);
                bail!("delegation refused: {:?}", refused.refusal)
            }
        }
    }

    fn final_check(&mut self, deadline_ms: u64) -> Result<()> {
        // Still before completion: the actor starts its first thread only after it answered
        // record 10, which the supervisor sends over the pair this check returns.
        self.census_with(true)?;
        ensure!(monotonic_ms()? < deadline_ms, "registration deadline");
        Ok(())
    }

    /// Every census of the completed pair: the registered actor runs its own threads.
    fn census(&mut self) -> Result<()> {
        self.census_with(false)
    }

    /// Revokes the generation first (latch `Closing`, bounded drain, `Retired`), fencing by
    /// the kill and reap of the held subtree when the drain times out; then always reaps.
    /// A failed reap or a drain still unconfirmed after the fence is returned, never a
    /// retirement success.
    fn refuse(&mut self) -> Result<()> {
        // Close the listening description before its name is retired.
        self.listener = None;
        let custody = std::mem::replace(&mut self.leaf, Custody::Gone);
        let tree = match &custody {
            Custody::Prepared(leaf) => Some(leaf.tree()),
            Custody::Delegated(leaf) => Some(leaf.tree()),
            Custody::Refused(tree) => Some(tree.as_ref()),
            Custody::Gone => None,
        };
        let writer = self.generation.take();
        let child = &mut self.child;
        let retired = generation::retire(writer.as_deref(), REVOKE_DRAIN, || match tree {
            Some(tree) => reap_held(tree, Owed::Born(child)),
            None => Err(anyhow::anyhow!("actor leaf custody lost before the reap")),
        });
        self.actor_monitor = None;
        self.held_arxd = None;
        reap::join([retired, retire_listeners(&self.custody)])
    }
}

/// The one C2 launch: under the listener custodian's lock, binds the root-only
/// `launch.sock`, claims the main TID's slot for `placement`, accepts B1's connection and
/// runs the nine records. The result is only an opaque registered pair that holds the
/// custodian for its whole life: success retires `launch.sock` after record 9, and the
/// pair's cleanup or any failure kills and drains the held subtree and retires both
/// listener names under the lock, every retirement failure propagated.
///
/// # Errors
///
/// The activation is not eligible, the claim refused, or any
/// registration failure, with any cleanup or retirement failure attached.
pub(super) fn register_launch(
    custody: Arc<Mutex<ListenerCustody>>,
    placement: Placement,
) -> Result<RegisteredPair<Registration>> {
    crate::service::unix::bootstrap::require_actor_launch()?;
    let port = installed_launch_port().context("the launch slot is closed")?;
    let listener = lock_until(&custody, Instant::now() + DRAIN_WINDOW)?.bind_registration()?;
    let born = match port.launch(placement) {
        controller::Reply::Born(born) => born,
        controller::Reply::Refused(refused) => {
            drop(listener);
            let error = match refused {
                Ok(()) => anyhow::anyhow!("launch slot refused"),
                Err(cleanup) => anyhow::anyhow!("launch slot refused; cleanup failed: {cleanup:#}"),
            };
            return Err(reap::refusal(error, retire_listeners(&custody)));
        }
    };
    // From here the registration's own guard (accept) and refusal (register) reap the
    // child and retire both names.
    registration::register(Registration::accept(custody, listener, born)?)
}

/// One supervisor census inside a stable eligibility bracket, retried only on transient
/// churn (`retry_churn`): a non-main task whose procfs entry vanished mid-census, or a roster
/// that changed between its two reads. A side census, task, missing-main or placement
/// refusal returns at once, and an accepted attempt ran every check over one stable roster.
fn supervisor_census(
    main: u32,
    mut side: impl FnMut() -> Result<()>,
    mut roster: impl FnMut() -> Result<Vec<u32>>,
    mut task: impl FnMut(u32) -> Result<()>,
    mut placement: impl FnMut() -> Result<String>,
    unit: &str,
) -> Result<()> {
    retry_churn(|| {
        side()?;
        bracketed_roster(main, &mut roster, |tid| {
            task(tid).map_err(|error| {
                if tid != main && vanished(&error) {
                    Churn("supervisor task exited during the census").into()
                } else {
                    error
                }
            })
        })?;
        ensure!(
            placement()? == format!("0::{unit}/supervisor\n"),
            "supervisor placement"
        );
        Ok(())
    })
}

/// This process's own task IDs, from procfs only.
fn own_task_ids() -> Result<Vec<u32>> {
    let directory = File::open("/proc/self/task")?;
    ensure!(
        fs::fstatfs(&directory)?.f_type == fs::PROC_SUPER_MAGIC,
        "task roster outside procfs"
    );
    let mut tids = Vec::new();
    for entry in std::fs::read_dir(format!(
        "/proc/self/fd/{}",
        std::os::fd::AsRawFd::as_raw_fd(&directory)
    ))?
    .take(ROSTER_MAX + 1)
    {
        tids.push(entry?.file_name().to_str().context("task ID")?.parse()?);
    }
    Ok(tids)
}

/// The registered pair as the supervisor's P2 lane authority (ADR 0101 (c), D2-2 C3). It
/// owns the pair and its one pinned manager connection; every lane check, revalidation and
/// retirement goes through it. Every census is bracketed by the pair's own stable
/// eligibility source: the held tree, the sole child in `process/cgroup.procs`, both
/// monitors and the generation (the pair's side census), the supervisor's task roster (every
/// task's root profile, groups, inherited filter and `supervisor` placement) and its fresh
/// own placement. **Unverified on real hardware.**
pub(crate) struct LivePair {
    pair: Option<crate::service::launch::registration::RegisteredPair<Registration>>,
    facts: PairFacts,
    /// pidfs identity of the birth child's original spawn-time pidfd.
    birth: (u64, u64),
    /// The supervisor's own pidfd, for the manager's `GetUnitByPIDFD`.
    own: OwnedFd,
    unit: ArxdUnitQuery,
    expected: ExpectedUnit,
    /// The main task's supplementary groups and inherited filter count at adoption.
    pins: (String, u64),
    /// The idle loss watch: stopped and joined on retirement, its outcome carried through
    /// cleanup; on loss it revokes the generation and fences the whole activation.
    watch: Option<(Latch, std::thread::JoinHandle<Option<generation::Revoked>>)>,
    /// The Phase 2 channel was handed off (one reader per phase).
    phase_two: bool,
}

impl LivePair {
    /// Adopts a registered pair: its authenticated facts, the supervisor's own exact
    /// `supervisor` placement under the unit, and a pinned manager connection, then one full
    /// manager revalidation. Any failure cleans the pair up; a cleanup failure is returned
    /// with the refusal.
    ///
    /// # Errors
    ///
    /// Incoherent facts, an unexpected placement or a manager refusal.
    pub(crate) fn open(
        mut pair: crate::service::launch::registration::RegisteredPair<Registration>,
        until: Instant,
    ) -> Result<Self> {
        let adopted = (|| -> Result<_> {
            let evidence = *pair.evidence()?;
            let a = evidence.activation;
            let side = pair.side()?;
            let child_image = dev_ino(side.held_arxd.as_ref().context("held arxd")?)?;
            let birth = net::pidfd_identity(side.child.pidfd())?;
            let facts = PairFacts {
                owner: a.owner,
                child: Sender {
                    pid: a.child_pid,
                    uid: a.owner.0,
                    gid: a.owner.1,
                },
                child_start: evidence.child_start,
                child_image,
                launch_id: a.launch_id,
                invocation: a.invocation,
                boot: a.boot,
                installation: a.installation,
                supervisor_pid: a.supervisor_pid,
                supervisor_start: a.supervisor_start,
                supervisor_image: a.supervisor_image,
                namespaces: a.namespaces,
            };
            ensure!(facts.coherent(), "registered pair facts");
            let control_group = unit_cgroup(&proc_text("/proc/self/cgroup")?, "supervisor")
                .context("supervisor placement")?;
            let pins = supervisor_pins(&proc_text("/proc/self/status")?)
                .context("supervisor groups and inherited filter")?;
            let expected = ExpectedUnit {
                invocation: a.invocation,
                main_pid: a.supervisor_pid,
                actor_pid: a.child_pid,
                control_group,
                revision: a.unit_definition,
            };
            let own = pidfd_open(getpid(), PidfdFlags::empty())?;
            let unit = ArxdUnitQuery::connect(QueryRole::Supervisor, manager_cutoff(until)?)
                .map_err(|_| anyhow::anyhow!("manager connection refused"))?;
            Ok((facts, birth, own, unit, expected, pins))
        })();
        match adopted {
            Ok((facts, birth, own, unit, expected, pins)) => {
                let mut live = Self {
                    pair: Some(pair),
                    facts,
                    birth,
                    own,
                    unit,
                    expected,
                    pins,
                    watch: None,
                    phase_two: false,
                };
                match live.revalidate(until).and_then(|()| live.watch(until)) {
                    Ok(()) => Ok(live),
                    Err(error) => Err(with_cleanup(error, live.retire())),
                }
            }
            Err(error) => Err(with_cleanup(error, pair.cleanup())),
        }
    }

    /// The census bracketed by the pair's stable eligibility source: the pair's side census
    /// (held tree, sole child, monitors, generation, quiet channel), then every supervisor
    /// task between two equal roster reads, then the fresh own placement.
    fn census(&mut self) -> Result<()> {
        let Self {
            pair,
            expected,
            pins,
            ..
        } = self;
        let pair = pair.as_mut().context("registered pair retired")?;
        let source = Arc::clone(pair.source()?);
        let read: &dyn EligibilitySource = &*source;
        let main = read.main();
        let unit = expected.control_group.as_str();
        let checked = eligibility::bracket(Some(read), |state| {
            supervisor_census(
                main,
                || pair.side().map(drop),
                own_task_ids,
                |tid| {
                    let status = proc_text(&format!("/proc/self/task/{tid}/status"))?;
                    let profile = supervisor_status(&status)
                        || (may_hold_setpcap(state, tid, main) && eligible_main_status(&status));
                    supervisor_task(
                        &status,
                        &proc_text(&format!("/proc/self/task/{tid}/cgroup"))?,
                        profile,
                        (pins.0.as_str(), pins.1),
                        unit,
                    )
                },
                || proc_text("/proc/self/cgroup"),
                unit,
            )
        });
        if checked.is_err() {
            pair.invalidate();
        }
        checked
    }

    /// Arms the idle loss watch (ADR 0101 A.4): with no request in flight, the loss of any
    /// required source (the birth task's pidfd, the registration channel's hangup or any
    /// unsolicited record on it, which is anything but the one awaited record 11 (D2-2 C5),
    /// the actor's or the supervisor's exec monitor, or the manager's answer for the unit)
    /// revokes the generation. A drain timeout fences the whole activation: `cgroup.kill` of the held
    /// actor subtree through an independent copy of the tree, then a bounded wait for it to
    /// drain. The thread's outcome is joined at retirement.
    fn watch(&mut self, until: Instant) -> Result<()> {
        let (expected, own) = (self.expected.clone(), self.own.try_clone()?);
        let side = self.pair()?.side()?;
        let window = Arc::clone(&side.window);
        let writer = Arc::clone(side.generation.as_ref().context("generation")?);
        let tree = match &side.leaf {
            Custody::Delegated(leaf) => leaf.tree().try_clone_with(OwnedFd::try_clone)?,
            _ => bail!("registered pair custody"),
        };
        let (actor, birth) = (
            side.child.pidfd().try_clone_to_owned()?,
            side.child.pidfd().try_clone_to_owned()?,
        );
        let channel = side.connection.try_clone()?;
        let monitor = |fd| {
            ExecMonitor::from_received_fd(fd).map_err(|e| anyhow::anyhow!("exec monitor: {e:?}"))
        };
        let actor_monitor = monitor(
            side.actor_monitor
                .as_ref()
                .context("actor monitor")?
                .try_clone_fd()?,
        )?;
        let supervisor_monitor =
            monitor(MAIN_MONITOR.get().context("main monitor")?.try_clone_fd()?)?;
        let mut unit = ArxdUnitQuery::connect(QueryRole::Supervisor, manager_cutoff(until)?)
            .map_err(|_| anyhow::anyhow!("watch manager connection refused"))?;
        let mut round = 0_u32;
        let live = |m: &ExecMonitor| matches!(m.poll_state(), MonitorState::Live);
        let sources = generation::IdleSources {
            actor: Box::new(move || net::pidfd_live(&actor)),
            channel: Box::new(move || channel_intact(channel.as_fd(), &window)),
            actor_monitor: Box::new(move || live(&actor_monitor)),
            supervisor_monitor: Box::new(move || live(&supervisor_monitor)),
            manager: Box::new(move || {
                round = round.wrapping_add(1);
                round % MANAGER_TICKS != 1
                    || unit
                        .verify(
                            birth.as_fd(),
                            own.as_fd(),
                            &expected,
                            Instant::now() + MANAGER_BUDGET,
                        )
                        .is_ok()
            }),
        };
        let fence = move || {
            if actor_leaf::kill(&KernelTree, &tree).is_ok() {
                let until = Instant::now() + DRAIN_WINDOW;
                while Instant::now() < until
                    && !actor_leaf::drained(&KernelTree, &tree).unwrap_or(false)
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        };
        let stop = Latch::default();
        let handle = generation::watch_loss(
            writer,
            sources,
            fence,
            (WATCH_TICK, REVOKE_DRAIN),
            stop.clone(),
        )?;
        self.watch = Some((stop, handle));
        Ok(())
    }

    fn pair(
        &mut self,
    ) -> Result<&mut crate::service::launch::registration::RegisteredPair<Registration>> {
        self.pair.as_mut().context("registered pair retired")
    }

    /// The census, then the manager for both original handles (the birth pidfd and the
    /// supervisor's own) under the caller's absolute cutoff, then the census again. The
    /// manager cutoff is fixed as an absolute instant before the side census that yields
    /// the birth pidfd and is carried into the query itself ([`manager_confirm`]): a side
    /// census that spends the budget refuses before any bus call, and no bus call starts
    /// or waits past the cutoff. Any refusal invalidates the pair.
    fn manager(&mut self, until: Instant) -> Result<()> {
        self.census()?;
        let Self {
            pair,
            unit,
            own,
            expected,
            ..
        } = self;
        let pair = pair.as_mut().context("registered pair retired")?;
        let side = &mut *pair;
        let confirmed = manager_confirm(
            until,
            move || {
                let side = side;
                Ok(side.side()?.child.pidfd())
            },
            |child, cutoff| {
                unit.verify(child, own.as_fd(), expected, cutoff)
                    .map_err(|_| anyhow::anyhow!("manager refused the registered unit"))
            },
        );
        if let Err(error) = confirmed {
            pair.invalidate();
            return Err(error);
        }
        self.census()?;
        ensure!(Instant::now() < until, "manager revalidation cutoff");
        Ok(())
    }

    fn invalidate(&mut self) {
        if let Some(pair) = self.pair.as_mut() {
            pair.invalidate();
        }
    }
}

/// A refusal with its cleanup outcome: a cleanup failure is attached, never dropped.
fn with_cleanup(error: anyhow::Error, cleanup: Result<()>) -> anyhow::Error {
    match cleanup {
        Ok(()) => error,
        Err(cleanup) => error.context(format!("cleanup failed: {cleanup:#}")),
    }
}

impl PairAuthority for LivePair {
    fn facts(&self) -> PairFacts {
        self.facts
    }

    fn check_lane(&mut self, socket: BorrowedFd<'_>, until: Instant) -> Result<OwnedFd> {
        let checked = (|| -> Result<OwnedFd> {
            let credentials = peer_credentials(socket)?;
            let pidfd = net::peer_pidfd(socket)?;
            let seen = PeerSeen {
                credentials,
                pidfs: net::pidfd_identity(&pidfd)?,
                live: net::pidfd_live(&pidfd) && socket_live(socket),
            };
            check_actor_peer(
                &seen,
                self.facts.child,
                self.birth,
                self.facts.supervisor_pid,
            )
            .map_err(|fault| anyhow::anyhow!("actor lane peer: {fault:?}"))?;
            self.manager(until)?;
            self.check_pidfd(pidfd.as_fd())?;
            Ok(pidfd)
        })();
        if checked.is_err() {
            self.invalidate();
        }
        checked
    }

    fn check_pidfd(&mut self, pidfd: BorrowedFd<'_>) -> Result<()> {
        let held = self.pair.is_some()
            && net::pidfd_identity(pidfd).is_ok_and(|id| id == self.birth)
            && net::pidfd_live(pidfd);
        if !held {
            self.invalidate();
            bail!("retained actor lane handle");
        }
        Ok(())
    }

    fn revalidate(&mut self, until: Instant) -> Result<()> {
        self.manager(until)
    }

    /// Hands Phase 2 its own description of the retained registration socket with the birth
    /// child's original `SO_PEERPIDFD`, record 8's confirmation and the generation, once.
    fn issuer_ready_channel(&mut self) -> Result<PhaseTwo> {
        ensure!(!self.phase_two, "issuer-ready channel already taken");
        self.phase_two = true;
        let birth = self.birth;
        let handoff = (|| -> Result<PhaseTwo> {
            let evidence = *self.pair()?.evidence()?;
            let side = self.pair()?.side()?;
            let peer = side.peer.try_clone()?;
            ensure!(
                net::pidfd_identity(&peer)? == birth,
                "registration peer task"
            );
            let channel = KernelChannel::new(
                side.connection.try_clone()?,
                peer,
                Some(Arc::clone(&side.window)),
            )?;
            Ok(PhaseTwo {
                channel: Box::new(channel),
                transcript: evidence.confirmation,
                generation: evidence.confirmed.generation,
            })
        })();
        if handoff.is_err()
            && let Ok(pair) = self.pair()
        {
            pair.invalidate();
        }
        handoff
    }

    /// A duplicate of the birth child's original spawn-time pidfd, checked against the pidfs
    /// identity recorded at adoption.
    fn actor_pidfd(&mut self) -> Result<OwnedFd> {
        let birth = self.birth;
        let side = self.pair()?.side()?;
        let pidfd = side.child.pidfd().try_clone_to_owned()?;
        ensure!(
            net::pidfd_identity(&pidfd)? == birth && net::pidfd_live(&pidfd),
            "birth task lost"
        );
        Ok(pidfd)
    }

    /// The pair generation's writer: every service ledger effect runs only while it is live.
    fn live_authorization(
        &mut self,
    ) -> Result<Arc<dyn crate::vm::linux_installed::LiveAuthorization>> {
        let side = self.pair()?.side()?;
        let writer = Arc::clone(side.generation.as_ref().context("generation")?);
        Ok(writer)
    }

    /// Stops the loss watch, then revokes the generation and reaps (`Registration::refuse`).
    fn retire(&mut self) -> Result<()> {
        // The watch's outcome is carried through cleanup: a panicked watch is an error,
        // and a fenced revocation is settled (or refused) by the pair's own retirement.
        let watched = match self.watch.take() {
            Some((stop, handle)) => {
                stop.trip();
                handle
                    .join()
                    .map(drop)
                    .map_err(|_| anyhow::anyhow!("generation watch panicked"))
            }
            None => Ok(()),
        };
        let cleaned = match self.pair.take() {
            Some(pair) => pair.cleanup(),
            None => Ok(()),
        };
        match (cleaned, watched) {
            (Ok(()), watched) => watched,
            (Err(error), Ok(())) => Err(error),
            (Err(error), Err(watch)) => Err(error.context(format!("{watch:#}"))),
        }
    }
}

impl Drop for LivePair {
    fn drop(&mut self) {
        if let Err(error) = self.retire() {
            eprintln!("arxd: registered pair cleanup incomplete: {error:#}");
        }
    }
}

#[test]
fn the_supervisor_census_retries_churn_but_never_a_refusal() {
    const UNIT: &str = "/system.slice/arxd.service";
    let placed = || -> Result<String> { Ok(format!("0::{UNIT}/supervisor\n")) };
    let gone = |raw| -> anyhow::Error { std::io::Error::from_raw_os_error(raw).into() };
    // A task appears between the reads, then a non-main task vanishes, then a stable census.
    for raw in [libc::ENOENT, libc::ESRCH] {
        let (mut rosters, mut sides, mut first) = (0, 0, true);
        supervisor_census(
            10,
            || {
                sides += 1;
                Ok(())
            },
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
            placed,
            UNIT,
        )
        .unwrap();
        assert_eq!((rosters, sides), (2 + 1 + 2, 3), "three whole attempts");
    }
    // A refused supervisor task stops attempt 1 even while the roster keeps churning.
    let (mut rosters, mut tasks) = (0, 0);
    let refused = supervisor_census(
        10,
        || Ok(()),
        || {
            rosters += 1;
            Ok(if rosters % 2 == 1 {
                vec![10, 11]
            } else {
                vec![10, 11, 12]
            })
        },
        |tid| {
            tasks += 1;
            if tid == 11 {
                supervisor_task("", "", false, ("", 1), UNIT)
            } else {
                Ok(())
            }
        },
        placed,
        UNIT,
    );
    assert!(refused.unwrap_err().downcast_ref::<Churn>().is_none());
    assert_eq!((rosters, tasks), (1, 2), "no retry");
    // Neither a side refusal, a vanished main, a missing main nor a foreign placement retries.
    let mut rosters = 0;
    let mut census = |side: bool, tids: Vec<u32>, main_gone: bool, placement: &str| {
        rosters = 0;
        let placement = placement.to_owned();
        supervisor_census(
            10,
            || if side { Ok(()) } else { bail!("pair side") },
            || {
                rosters += 1;
                Ok(tids.clone())
            },
            |tid| {
                if main_gone && tid == 10 {
                    Err(gone(libc::ESRCH))
                } else {
                    Ok(())
                }
            },
            || Ok(placement.clone()),
            UNIT,
        )
        .map(|()| rosters)
        .map_err(|error| (error, rosters))
    };
    let ok = format!("0::{UNIT}/supervisor\n");
    assert_eq!(census(true, vec![10, 11], false, &ok).unwrap(), 2);
    assert_eq!(census(false, vec![10, 11], false, &ok).unwrap_err().1, 0);
    assert_eq!(census(true, vec![10, 11], true, &ok).unwrap_err().1, 1);
    assert_eq!(census(true, vec![11, 12], false, &ok).unwrap_err().1, 1);
    let foreign = format!("0::{UNIT}/actor\n");
    assert_eq!(
        census(true, vec![10, 11], false, &foreign).unwrap_err().1,
        2
    );
    // A main task gone from the second read is no churn, whatever else changed.
    let mut rosters = 0;
    let refused = supervisor_census(
        10,
        || Ok(()),
        || {
            rosters += 1;
            Ok(if rosters == 2 {
                vec![11, 12]
            } else {
                vec![10, 11]
            })
        },
        |_| Ok(()),
        placed,
        UNIT,
    );
    assert!(refused.unwrap_err().downcast_ref::<Churn>().is_none());
    assert_eq!(rosters, 2, "no retry");
    // Persistent churn fails closed after eight whole attempts.
    let mut rosters = 0;
    let churn = supervisor_census(
        10,
        || Ok(()),
        || {
            rosters += 1;
            Ok(if rosters % 2 == 1 {
                vec![10]
            } else {
                vec![10, 11]
            })
        },
        |_| Ok(()),
        placed,
        UNIT,
    );
    assert!(churn.unwrap_err().downcast_ref::<Churn>().is_some());
    assert_eq!(rosters, 2 * 8);
}

/// Every refusal the process half of [`leaf_exclusive`] must make, whatever the thread rule.
#[cfg(test)]
fn refuses_every_foreign_process(threads: &[u8], single_thread: bool) {
    const ALONE: &[u8] = b"4242\n";
    let check = |kind: &[u8], before: &[u8], after: &[u8]| {
        leaf_exclusive(kind, before, threads, after, 4242, single_thread)
    };
    check(b"domain\n", ALONE, ALONE).unwrap();
    for kind in [
        &b"threaded\n"[..],
        b"domain threaded\n",
        b"domain invalid\n",
        b"domain",
        b"",
    ] {
        assert!(check(kind, ALONE, ALONE).is_err(), "{kind:?}");
    }
    for procs in [
        &b"4242\n4243\n"[..],
        b"4243\n4242\n",
        b"4242\n4242\n",
        b"4243\n",
        b"4242",
        b"04242\n",
        b"",
    ] {
        assert!(
            check(b"domain\n", procs, ALONE).is_err(),
            "before {procs:?}"
        );
        assert!(check(b"domain\n", ALONE, procs).is_err(), "after {procs:?}");
    }
}

#[test]
fn until_registration_completes_the_actor_is_one_process_with_one_thread() {
    refuses_every_foreign_process(b"4242\n", true);
    for threads in [
        &b"4242\n4243\n"[..],
        b"4243\n4242\n",
        b"4242\n4242\n",
        b"4243\n",
        b"4242",
        b"04242\n",
        b"+4242\n",
        b" 4242\n",
        b"4242 \n",
        b"4242\n\n",
        b"\n",
        b"",
    ] {
        assert!(
            leaf_exclusive(b"domain\n", b"4242\n", threads, b"4242\n", 4242, true).is_err(),
            "{threads:?}"
        );
    }
}

#[test]
fn a_registered_actor_may_run_bounded_threads_but_never_a_second_process() {
    let check =
        |threads: &[u8]| leaf_exclusive(b"domain\n", b"4242\n", threads, b"4242\n", 4242, false);
    // The main thread and two workers, in the kernel's unspecified order.
    refuses_every_foreign_process(b"4242\n4250\n4251\n", false);
    for threads in [&b"4242\n"[..], b"4251\n4242\n4250\n", b"4294967295\n4242\n"] {
        check(threads).unwrap();
    }
    let roster = |count: u32| {
        let tids: Vec<String> = (4242..4242 + count).map(|tid| tid.to_string()).collect();
        tids.join("\n") + "\n"
    };
    let bound = u32::try_from(ROSTER_MAX).unwrap();
    check(roster(bound).as_bytes()).unwrap();
    assert!(check(roster(bound + 1).as_bytes()).is_err());
    for threads in [
        &b"4250\n4251\n"[..],
        b"4242\n4250\n4250\n",
        b"4242\n4242\n",
        b"4242\n0\n",
        b"4242\n04250\n",
        b"4242\n+4250\n",
        b"4242\n-4250\n",
        b"4242\n 4250\n",
        b"4242\n4250 \n",
        b"4242\n4250\r\n",
        b"4242\n\n4250\n",
        b"4242\n4250",
        b"4242\n4294967296\n",
        b"4242\nworker\n",
        b"4242\n\xff\n",
        b"\n",
        b"",
    ] {
        assert!(check(threads).is_err(), "{threads:?}");
    }
}

#[test]
fn registration_census_accepts_only_the_awaited_reply() {
    use crate::service::launch::issuer_ready::{Channel as _, kernel::census_pair};

    let (connection, _reader, actor, window) = census_pair();
    net::send(&actor, b"early", &[]).unwrap();
    assert_eq!(
        registration_channel(None, connection.as_fd(), &window).unwrap(),
        Channel::Unsolicited
    );

    let (connection, mut reader, actor, window) = census_pair();
    let census = || registration_channel(None, connection.as_fd(), &window).unwrap();
    reader.send(b"ten").unwrap();
    net::send(&actor, b"eleven", &[]).unwrap();
    assert_eq!(census(), Channel::Quiet);
    assert!(channel_intact(connection.as_fd(), &window));
    net::send(&actor, b"duplicate", &[]).unwrap();
    let cutoff = reader.now_ms().unwrap() + 5_000;
    assert_eq!(reader.receive(cutoff).unwrap().bytes, b"eleven");
    assert_eq!(census(), Channel::Unsolicited);
    assert!(!channel_intact(connection.as_fd(), &window));

    let (connection, mut reader, actor, window) = census_pair();
    reader.send(b"ten").unwrap();
    net::send(&actor, b"eleven", &[]).unwrap();
    drop(actor);
    assert_eq!(
        registration_channel(None, connection.as_fd(), &window).unwrap(),
        Channel::HungUp
    );
}
