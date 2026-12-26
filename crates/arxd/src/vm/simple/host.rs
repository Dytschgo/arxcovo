//! One throwaway VM at a time, from creation to confirmed removal, and the
//! static VM beside it, whose files stay. One thread owns each machine for its
//! whole life; callers only ask it to stop and wait for the outcome.
use super::{
    Caps, IMAGE_LENGTH, IMAGE_SHA256,
    activity::Outcome,
    command::{Report, Run},
    config::{Settings, StaticVmConfig},
    dir::Dir,
    guest::{Command, Guest, Output, Receipt, TRANSFER_BUDGET, Tail},
    health::Health,
    home::Home,
    image::{Image, Images, verify_image},
    ingress::Inbound,
    launcher,
    scratch::{DISK, SEED, Scratch, VARS, empty_overlay},
    seed,
    transfer::{Destination, TransferDir, parts},
};
use crate::{
    local::vm_status,
    vm::{Capacity, HostObservation, Id, Refusal, Resources, VmPolicy},
};
use anyhow::{Context, Result, bail, ensure};
use arx_guest::simple::{Get, MAX_TRANSFER_BYTES, Put};
use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError, TryLockError,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime},
};

const MIB: u64 = 1024 * 1024;
pub(super) const GIB: u64 = 1024 * MIB;
/// The sparse disk's fixed virtual size, which its host file cannot outgrow
/// by more than qcow2 metadata.
pub(super) const DISK_BYTES: u64 = 20 * GIB;
/// Seed, firmware variables and qcow2 metadata on top of the disk itself.
const EXTRA_BYTES: u64 = 128 * MIB;
/// What QEMU itself may take on top of the guest's memory.
const OVERHEAD_RAM: u64 = 512 * MIB;
const MAX_AGENT: u64 = 32 * MIB;
const BOOT_BUDGET: Duration = Duration::from_mins(4);
const STOP_BUDGET: Duration = Duration::from_secs(30);
/// For the static VM to stop its services and write everything to its disk.
const SHUTDOWN_BUDGET: Duration = Duration::from_secs(20);
/// All of that, even if the machine had only just been started.
const HALT_BUDGET: Duration = Duration::from_secs(45);
/// For the machine of an `arxd` that was killed to end as well.
const LEFTOVER_BUDGET: Duration = Duration::from_secs(5);
const TRANSFER_CLEANUP: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_millis(100);
const LOST: &str = "lost the guest agent";
const KEPT: &str = "static VMs cannot be deleted by agents";

/// The repository's resource policy with this mode's smaller limits. The
/// owner's RAM reserve, free-disk floor and half-the-CPUs rule stay.
pub(super) fn policy() -> VmPolicy {
    VmPolicy {
        disk_cap: 21 * GIB,
        max_guest_ram: 4 * GIB,
        max_vcpus: 4,
        ..VmPolicy::default()
    }
}

/// The same for the static VM, within the limits of its configuration.
fn static_policy() -> VmPolicy {
    VmPolicy {
        disk_cap: 101 * GIB,
        max_guest_ram: 8 * GIB,
        max_vcpus: 8,
        ..VmPolicy::default()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum State {
    Starting,
    Running,
    Stopping,
    /// The machine is gone but its directory is not. Blocks a new VM.
    CleanupFailed(String),
    Removed(String),
    /// Only the static VM: not running, with its disk in place.
    Stopped(String),
}

/// How long a throwaway VM may live, counted from its creation. It ends when
/// either clock says so: a suspended host, or one whose clock was set back,
/// still expires.
#[derive(Clone, Copy, Debug)]
pub(super) struct Lease {
    pub lifetime_seconds: u32,
    pub wall: SystemTime,
    pub monotonic: Instant,
}

impl Lease {
    fn new(lifetime_seconds: u32) -> Self {
        let lifetime = Duration::from_secs(lifetime_seconds.into());
        Self {
            lifetime_seconds,
            wall: SystemTime::now() + lifetime,
            monotonic: Instant::now() + lifetime,
        }
    }

    fn remaining(&self) -> Duration {
        self.wall
            .duration_since(SystemTime::now())
            .unwrap_or_default()
            .min(self.monotonic.saturating_duration_since(Instant::now()))
    }
}

struct Vm {
    id: Id,
    /// As it was created; its [`Lease`] can be extended since.
    caps: Caps,
    /// What its disk is based on.
    image: Arc<Image>,
    /// The size of its disk as the guest sees it.
    disk_bytes: u64,
    /// How much of its memory the machine has really taken so far.
    resident: AtomicU64,
    /// Absent while a command or a transfer runs: its thread owns the
    /// connection.
    guest: Mutex<Option<Guest>>,
    /// The running command, or the last finished one.
    run: Mutex<Option<Arc<Run>>>,
    /// Once its inbound connections are carried. Only this run's.
    health: Mutex<Option<Health>>,
    state: Mutex<Progress>,
    changed: Condvar,
}

struct Progress {
    state: State,
    /// `None` for the static VM, which is kept. Under the same lock as `stop`,
    /// so an extension comes either before the VM's end or too late.
    lease: Option<Lease>,
    /// Set once: why the owning thread must stop the machine.
    stop: Option<String>,
    /// The serial console of the machine, from its launch until its end
    /// begins. Under the same lock as `state`, so nobody can read what comes
    /// after that, such as the text of QEMU's monitor.
    console: Option<Tail>,
    /// Console tail of a machine that ended on its own.
    log: Option<String>,
    /// Until the transfer's thread has also cleaned up the host file.
    transferring: bool,
}

impl Progress {
    /// The first reason stays, and is returned.
    fn stop(&mut self, reason: &str) -> &str {
        self.stop.get_or_insert_with(|| reason.to_owned())
    }

    /// For good, even if a clock is set back afterwards.
    fn expire(&mut self) {
        if self.lease.is_some_and(|lease| lease.remaining().is_zero()) {
            self.stop("lifetime limit reached");
        }
    }
}

#[derive(Debug)]
pub(super) struct Status {
    pub id: Id,
    /// With the lifetime as it is now.
    pub caps: Caps,
    /// `None` for the default image.
    pub image: Option<String>,
    pub state: State,
    pub expires_in: Duration,
    pub log: Option<String>,
}

/// A refusal the caller may read. Host paths stay out of it.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct Refused(pub String);

impl<T: std::fmt::Display> From<T> for Refused {
    fn from(reason: T) -> Self {
        Self(reason.to_string())
    }
}

/// Why a call has no result, and whether its work had begun by then.
#[derive(Debug)]
pub(super) struct Failure(pub String, pub Outcome);

impl Failure {
    /// The work had begun, so it may have had an effect.
    fn late(Refused(reason): Refused) -> Self {
        Self(reason, Outcome::Failed)
    }
}

impl<T: Into<Refused>> From<T> for Failure {
    fn from(reason: T) -> Self {
        Self(reason.into().0, Outcome::Refused)
    }
}

/// The static VM's own part of [`Status`].
#[derive(Debug)]
pub(super) struct StaticStatus<'a> {
    pub config: &'a StaticVmConfig,
    pub disk_bytes: u64,
    pub status: Status,
}

/// The owner's static VM, whether it runs or not.
struct Fixed {
    config: StaticVmConfig,
    home: Home,
}

/// One lock for both VMs, so each is admitted with the other one counted.
#[derive(Default)]
struct Slot {
    vm: Option<Arc<Vm>>,
    /// The static VM's present or last run, from the start on.
    fixed: Option<Arc<Vm>>,
    closing: bool,
}

/// What a VM can still take from the host, beyond what it already has.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Claim {
    pub vcpus: u32,
    pub ram: u64,
    pub disk: u64,
}

/// The host now, with the free space where the directory is.
type Observe = fn(&Dir) -> Result<HostObservation>;

pub(super) struct Host {
    settings: Settings,
    images: Images,
    observe: Observe,
    scratch: Scratch,
    fixed: Option<Fixed>,
    transfer: Option<TransferDir>,
    slot: Mutex<Slot>,
    /// One daemon per state directory, held until this process ends.
    _lock: File,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `None` if it is taken right now.
fn try_lock<T>(mutex: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    match mutex.try_lock() {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

fn new_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    // On Windows the private directory passes its access rights on.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(dir.join(name))?.write_all(bytes)?;
    Ok(())
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        !bytes.is_empty() && bytes.len() as u64 <= limit,
        "{} has an unexpected size",
        path.display()
    );
    Ok(bytes)
}

fn observe(dir: &Dir) -> Result<HostObservation> {
    let mut system = sysinfo::System::new();
    system.refresh_memory();
    Ok(HostObservation {
        // The owner starts this mode by hand; it never runs unattended.
        owner_idle: Some(true),
        logical_cpus: Some(u32::try_from(std::thread::available_parallelism()?.get())?),
        available_ram: Some(system.available_memory()),
        capacity: Some(Capacity {
            free_bytes: dir.free_bytes()?,
            managed_bytes: 0,
        }),
    })
}

/// The host as it would be if a VM had already taken all it may.
pub(super) fn without(observed: HostObservation, claim: Claim) -> HostObservation {
    HostObservation {
        // The policy allows half of them.
        logical_cpus: observed
            .logical_cpus
            .map(|cpus| cpus.saturating_sub(claim.vcpus.saturating_mul(2))),
        available_ram: observed
            .available_ram
            .map(|ram| ram.saturating_sub(claim.ram)),
        capacity: observed.capacity.map(|capacity| Capacity {
            free_bytes: capacity.free_bytes.saturating_sub(claim.disk),
            ..capacity
        }),
        ..observed
    }
}

/// A new throwaway VM.
pub(super) fn admit(caps: Caps, observed: HostObservation) -> Result<(), Refused> {
    if !caps.valid() {
        return Err("vcpus, memory_mib or lifetime_seconds is outside the limits".into());
    }
    within(policy(), caps, DISK_BYTES + EXTRA_BYTES, observed)
}

/// `disk` is what the VM's files can still grow by.
fn within(
    policy: VmPolicy,
    caps: Caps,
    disk: u64,
    observed: HostObservation,
) -> Result<(), Refused> {
    let resources = Resources {
        vcpus: caps.vcpus,
        guest_ram: u64::from(caps.memory_mib) * MIB,
        overhead_ram: OVERHEAD_RAM,
    };
    policy
        .host(observed, resources)
        .and_then(|capacity| policy.disk(capacity, 0, disk))
        .map_err(|reason| {
            Refused(match reason {
                Refusal::Ram => "not enough free memory above the owner's 16 GiB reserve; try a smaller memory_mib"
.into(),
                Refusal::Cpu => "too many vCPUs for this machine".into(),
                Refusal::Disk => "not enough free disk above the owner's reserve".into(),
                other => format!("refused: {other:?}"),
            })
        })
}

impl Host {
    /// Takes the state directory, checks the images and removes what a crashed
    /// daemon left behind.
    pub fn open(state_dir: &Path, settings: Settings) -> Result<Arc<Self>> {
        verify_image(File::open(&settings.image)?, IMAGE_LENGTH, IMAGE_SHA256)?;
        Self::take(state_dir, settings, observe)
    }

    pub(super) fn take(
        state_dir: &Path,
        settings: Settings,
        observe: Observe,
    ) -> Result<Arc<Self>> {
        let state = Dir::open(state_dir).context("state_dir refused")?;
        let lock = state
            .open_or_create("lock")
            .context("cannot open the state lock")?;
        ensure!(
            lock.try_lock().is_ok(),
            "another arxd already uses this state_dir"
        );
        let images = Images::open(&settings)?;
        let transfer = settings
            .transfer_dir
            .as_deref()
            .map(TransferDir::open)
            .transpose()?;
        let mut slot = Slot::default();
        let fixed = match settings.static_vm.clone() {
            Some(config) => {
                let image = images.named(config.image.as_deref())?;
                let home = Home::open(&state, state_dir, &config.name, &image.sha256)
                    .context("the static VM's directory is refused")?;
                let configured = u64::from(config.disk_gib) * GIB;
                let disk = home.disk_bytes()?;
                // A disk that is already there was checked when it was made.
                if disk.is_none() {
                    image.fits(configured).context("static_vm refused")?;
                }
                let disk_bytes = disk.unwrap_or(configured);
                if disk_bytes != configured {
                    eprintln!(
                        "arxd: the static VM keeps its disk of {disk_bytes} bytes; disk_gib counts only for a new one"
                    );
                }
                slot.fixed = Some(Vm::fixed(
                    &config,
                    &home,
                    image,
                    disk_bytes,
                    State::Stopped("not started since arxd started".into()),
                ));
                Some(Fixed { config, home })
            }
            None => None,
        };
        let host = Self {
            settings,
            images,
            observe,
            transfer,
            scratch: Scratch::open(&state, state_dir)?,
            fixed,
            slot: Mutex::new(slot),
            _lock: lock,
        };
        for id in host.scratch.leftovers()? {
            let deadline = Instant::now() + LEFTOVER_BUDGET;
            while host.scratch.in_use(id)? {
                ensure!(
                    Instant::now() < deadline,
                    "VM {} from an earlier run is still running",
                    hex::encode(id)
                );
                std::thread::sleep(TICK);
            }
            host.scratch.remove(id)?;
            eprintln!("arxd: simple VM {} removed (leftover)", hex::encode(id));
        }
        Ok(Arc::new(host))
    }

    /// The names that [`Self::create`] takes, and nothing else about them.
    pub fn image_names(&self) -> Vec<&str> {
        self.images.names().collect()
    }

    /// Every image, and whether it fits the disk that [`Self::create`] makes.
    /// Known since the start of `arxd`, so no file or VM is touched.
    pub fn images(&self) -> impl Iterator<Item = (&Image, bool)> {
        self.images
            .all()
            .map(|image| (image, image.fits(DISK_BYTES).is_ok()))
    }

    /// `image` is a configured name. Without one it is the default image.
    pub fn create(self: &Arc<Self>, caps: Caps, image: Option<&str>) -> Result<Status, Refused> {
        let image = self.images.named(image)?;
        image.fits(DISK_BYTES)?;
        let mut slot = lock(&self.slot);
        if slot.closing {
            return Err("arxd is shutting down".into());
        }
        if let Some(vm) = &slot.vm
            && !matches!(lock(&vm.state).state, State::Removed(_))
        {
            return Err("only one VM at a time; delete the current one first".into());
        }
        let host = (self.observe)(self.scratch.root())?;
        admit(caps, without(host, self.claim(slot.fixed.as_deref())))?;
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| Refused("no randomness for an ID".into()))?;
        let lease = Lease::new(caps.lifetime_seconds);
        let vm = Vm::new(id, caps, image, Some(lease), DISK_BYTES, State::Starting);
        self.launch(&vm)?;
        let status = vm.status();
        slot.vm = Some(vm);
        Ok(status)
    }

    /// Start the thread that owns `vm`.
    fn launch(self: &Arc<Self>, vm: &Arc<Vm>) -> Result<(), Refused> {
        let (host, owned) = (self.clone(), vm.clone());
        std::thread::Builder::new()
            .name("simple-vm".into())
            .spawn(move || host.own(&owned))?;
        Ok(())
    }

    /// Nothing for a VM that has ended.
    fn claim(&self, vm: Option<&Vm>) -> Claim {
        let ended = |state: &State| {
            matches!(
                state,
                State::Stopped(_) | State::Removed(_) | State::CleanupFailed(_)
            )
        };
        let Some(vm) = vm.filter(|vm| !ended(&lock(&vm.state).state)) else {
            return Claim::default();
        };
        let materialized = match &self.fixed {
            Some(fixed) if vm.is_static() => fixed.home.materialized(),
            _ => self.scratch.materialized(vm.id),
        };
        Claim {
            vcpus: vm.caps.vcpus,
            // What it has already taken is missing in the observation too.
            ram: (u64::from(vm.caps.memory_mib) * MIB + OVERHEAD_RAM)
                .saturating_sub(vm.resident.load(Ordering::Relaxed)),
            disk: vm
                .disk_bytes
                .saturating_add(EXTRA_BYTES)
                .saturating_sub(materialized),
        }
    }

    fn fixed(&self) -> Result<&Fixed, Refused> {
        self.fixed
            .as_ref()
            .ok_or_else(|| "no static VM is configured".into())
    }

    /// The static VM's present or last run, or `None` if none is configured.
    pub fn static_status(&self, wait: Duration) -> Option<StaticStatus<'_>> {
        let fixed = self.fixed.as_ref()?;
        let vm = lock(&self.slot).fixed.clone()?;
        // A start that fails is over only once its reason is known.
        vm.wait(wait, |state| {
            !matches!(state, State::Starting | State::Stopping)
        });
        Some(StaticStatus {
            config: &fixed.config,
            disk_bytes: vm.disk_bytes,
            status: vm.status(),
        })
    }

    /// Start the static VM, unless it already runs or is about to.
    pub fn static_start(self: &Arc<Self>) -> Result<(), Refused> {
        let Fixed { config, home } = self.fixed()?;
        let mut slot = lock(&self.slot);
        if slot.closing {
            return Err("arxd is shutting down".into());
        }
        let last = slot.fixed.clone();
        match last.as_ref().map(|vm| vm.status().state) {
            Some(State::Starting | State::Running) => return Ok(()),
            Some(State::Stopping) => {
                return Err("the static VM is still stopping; try again".into());
            }
            _ => {}
        }
        let configured = u64::from(config.disk_gib) * GIB;
        let admitted = (|| {
            let disk_bytes = home.disk_bytes()?.unwrap_or(configured);
            home.require_same_image()?;
            let image = self.images.named(config.image.as_deref())?;
            image.fits(disk_bytes)?;
            let vm = Vm::fixed(config, home, image, disk_bytes, State::Starting);
            let host = (self.observe)(home.dir())?;
            let growth = disk_bytes
                .saturating_add(EXTRA_BYTES)
                .saturating_sub(home.materialized());
            let host = without(host, self.claim(slot.vm.as_deref()));
            within(static_policy(), vm.caps, growth, host)?;
            self.launch(&vm)?;
            Ok(vm)
        })();
        match admitted {
            Ok(vm) => slot.fixed = Some(vm),
            Err(Refused(reason)) => {
                if let Some(last) = last {
                    last.set(State::Stopped(format!("not started: {reason}")));
                }
                return Err(Refused(reason));
            }
        }
        Ok(())
    }

    /// Returns at once. Whatever goes wrong shows in the static VM's status.
    pub fn auto_start(self: &Arc<Self>) {
        if self
            .fixed
            .as_ref()
            .is_some_and(|fixed| fixed.config.auto_start)
            && let Err(Refused(reason)) = self.static_start()
        {
            eprintln!("arxd: static VM not started: {reason}");
        }
    }

    /// Shut the static VM down, unless it is stopped already. Its files stay.
    pub fn static_stop(&self) -> Result<(), Failure> {
        self.fixed()?;
        let vm = lock(&self.slot).fixed.clone();
        vm.map_or(Ok(()), |vm| Self::halt(&vm, "stopped on request"))
    }

    /// The HTTP response code of the service selected by the owner. The
    /// answer is about the run of the VM that was asked, and is given only while
    /// that run goes on. Whatever it is, the VM and its other work go on too.
    pub fn static_health(&self) -> Result<Option<u16>, Refused> {
        let check = self.fixed()?.config.health_check.as_ref();
        let check = check.ok_or("no health check is configured for the static VM")?;
        let vm = lock(&self.slot).fixed.clone();
        let vm = vm
            .filter(|vm| vm.goes_on())
            .ok_or("the static VM is not running")?;
        let health = lock(&vm.health).clone();
        let health = health.ok_or("the static VM is not reachable yet; try again")?;
        let code = health.check(check)?;
        let slot = lock(&self.slot);
        let same = slot.fixed.as_ref().is_some_and(|now| Arc::ptr_eq(now, &vm));
        if !same || !vm.goes_on() {
            return Err("the static VM was stopped during the health check".into());
        }
        Ok(code)
    }

    fn halt(vm: &Vm, reason: &str) -> Result<(), Failure> {
        let stopped = |state: &State| matches!(state, State::Stopped(_));
        if !stopped(&vm.status().state) {
            vm.stop(reason);
            vm.wait(HALT_BUDGET, stopped);
        }
        if stopped(&vm.status().state) {
            Ok(())
        } else {
            Err(Failure::late(
                "the static VM has not stopped yet; try again".into(),
            ))
        }
    }

    /// The owning thread, from the first file to the last.
    fn own(&self, vm: &Arc<Vm>) {
        let name = vm.label();
        eprintln!("arxd: {name} starting");
        // A panic must not skip the removal below; the machine itself is
        // killed by the guard in `live`.
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.live(vm)))
            .unwrap_or_else(|_| Err(anyhow::anyhow!("internal error")));
        let reason = ended.unwrap_or_else(|error| {
            eprintln!("arxd: {name} failed: {error:#}");
            "it failed to start or run; arxd's terminal has the details".into()
        });
        vm.set(State::Stopping);
        // Neither lock is ever held while a command runs. Its thread ends by
        // itself, because the machine and with it the connection are gone.
        *lock(&vm.guest) = None;
        *lock(&vm.run) = None;
        // A transfer's thread ends the same way, but has a host file to clean
        // up, which must not be cut short when arxd exits next.
        vm.wait_for(TRANSFER_CLEANUP, |progress| !progress.transferring);
        if vm.is_static() {
            eprintln!("arxd: {name} stopped: {reason}");
            vm.set(State::Stopped(reason));
            return;
        }
        match self.scratch.remove(vm.id) {
            Ok(()) => {
                eprintln!("arxd: {name} removed: {reason}");
                vm.set(State::Removed(reason));
            }
            Err(error) => {
                eprintln!("arxd: {name} is stopped but not removed: {error:#}");
                vm.set(State::CleanupFailed(reason));
            }
        }
    }

    /// The files of a new throwaway VM.
    fn files(&self, vm: &Vm) -> Result<PathBuf> {
        let dir = self.scratch.create(vm.id)?;
        let agent = read_bounded(&self.settings.guest_agent, MAX_AGENT)?;
        new_file(&dir, SEED, &seed::render(vm.id, &agent, vm.caps.internet)?)?;
        new_file(
            &dir,
            VARS,
            &read_bounded(&self.settings.firmware_vars, 4 * MIB)?,
        )?;
        new_file(&dir, DISK, &empty_overlay(DISK_BYTES))?;
        Ok(dir)
    }

    /// The static VM's files, which only the first start makes.
    fn kept_files(&self, vm: &Vm, home: &Home) -> Result<PathBuf> {
        let deadline = Instant::now() + LEFTOVER_BUDGET;
        while home.in_use()? {
            ensure!(
                Instant::now() < deadline,
                "a machine of an earlier run still uses the static VM's disk"
            );
            std::thread::sleep(TICK);
        }
        let agent = read_bounded(&self.settings.guest_agent, MAX_AGENT)?;
        let seed = seed::render_static(vm.id, &agent, vm.caps.internet, vm.caps.ingress)?;
        let vars = read_bounded(&self.settings.firmware_vars, 4 * MIB)?;
        home.prepare(&seed, &vars, vm.disk_bytes)
    }

    fn live(&self, vm: &Arc<Vm>) -> Result<String> {
        struct Kill(launcher::Machine);
        impl Drop for Kill {
            fn drop(&mut self) {
                let _ = self.0.kill();
            }
        }

        let started = Instant::now();
        let fixed = self.fixed.as_ref().filter(|_| vm.is_static());
        // Before the machine, so an address that is taken costs no boot.
        let mut inbound = match fixed.map(|fixed| Inbound::bind(&fixed.config.forwards)) {
            Some(Err(error)) => {
                eprintln!("arxd: static VM: {error:#}");
                return Ok("a listen address of its forwards is in use or not on this host; arxd's terminal has the details".into());
            }
            bound => bound.transpose()?,
        };
        let dir = match fixed {
            Some(fixed) => self.kept_files(vm, &fixed.home)?,
            None => self.files(vm)?,
        };
        let (machine, mut guest) =
            launcher::launch(&self.settings, &vm.image.path, &dir, vm.id, vm.caps)?;
        let mut machine = Kill(machine);
        // Before the agent answers, which it may never do.
        lock(&vm.state).console = Some(machine.0.serial());

        let greeted = vm.clone();
        std::thread::spawn(move || match guest.ready(started + BOOT_BUDGET) {
            Ok(()) => {
                eprintln!(
                    "arxd: {} running after {:.1} s",
                    greeted.label(),
                    started.elapsed().as_secs_f32()
                );
                *lock(&greeted.guest) = Some(guest);
                greeted.running();
            }
            Err(error) => {
                greeted.stop(&format!("boot failed: {error}"));
            }
        });

        loop {
            // Its own statement: the lock must be free again for `keep_log`.
            let stop = lock(&vm.state).stop.clone();
            if let Some(mut reason) = stop {
                let failed = reason.starts_with("boot failed") || reason.starts_with(LOST);
                if vm.is_static() {
                    vm.set(State::Stopping);
                    // On Windows the power button switches the serial port to
                    // QEMU's monitor. Finish both live and saved readings first.
                    if failed {
                        vm.keep_log(&machine.0);
                    }
                    drop(inbound.take());
                    if !shut_down(&mut machine.0)? {
                        reason.push_str("; it did not shut down in time and was switched off");
                    }
                }
                machine.0.kill()?;
                if failed && !vm.is_static() {
                    vm.keep_log(&machine.0);
                }
                return Ok(reason);
            }
            if machine.0.exited()? {
                vm.keep_log(&machine.0);
                return Ok("the guest shut down or QEMU exited".into());
            }
            // Only for a second VM beside this one.
            if self.fixed.is_some() {
                vm.resident
                    .store(machine.0.resident_bytes(), Ordering::Relaxed);
            }
            // The agent has opened its end by now.
            if let Some(inbound) = &mut inbound
                && lock(&vm.state).state == State::Running
                && let Some(port) = machine.0.ingress.take()
            {
                match inbound.attach(port) {
                    Ok(link) => *lock(&vm.health) = Some(Health::new(link)),
                    Err(error) => {
                        vm.stop(&format!("cannot carry its forwards: {error}"));
                    }
                }
            }
            lock(&vm.state).expire();
            std::thread::sleep(TICK);
        }
    }

    fn current(&self, id: Id) -> Result<Arc<Vm>, Refused> {
        let slot = lock(&self.slot);
        [&slot.vm, &slot.fixed]
            .into_iter()
            .flatten()
            .find(|vm| vm.id == id)
            .cloned()
            .ok_or_else(|| "no such simple-mode VM".into())
    }

    /// The current throwaway VM, or the last one with the reason it ended.
    pub fn status(&self, wait: Duration) -> Option<Status> {
        let vm = lock(&self.slot).vm.clone()?;
        vm.wait(wait, |state| *state != State::Starting);
        Some(vm.status())
    }

    /// The VMs that there are, as the owner's dashboard shows them: without
    /// names, addresses, reasons or logs. It never waits: `None` means that
    /// another call holds one of the locks, and the caller can ask again.
    pub fn overview(&self) -> Option<Vec<vm_status::Vm>> {
        let present = {
            let slot = try_lock(&self.slot)?;
            [slot.vm.clone(), slot.fixed.clone()]
        };
        let mut vms = Vec::new();
        for vm in present.into_iter().flatten() {
            let progress = try_lock(&vm.state)?;
            let state = match &progress.state {
                State::Starting => vm_status::State::Starting,
                State::Running => vm_status::State::Running,
                State::Stopping => vm_status::State::Stopping,
                State::Stopped(_) => vm_status::State::Stopped,
                State::CleanupFailed(_) => vm_status::State::CleanupFailed,
                State::Removed(_) => continue,
            };
            vms.push(vm_status::Vm {
                id: hex::encode(vm.id),
                kind: if vm.is_static() {
                    vm_status::Kind::Static
                } else {
                    vm_status::Kind::Temporary
                },
                state,
                vcpus: vm.caps.vcpus,
                memory_mib: vm.caps.memory_mib,
                disk_gib: u32::try_from(vm.disk_bytes.div_ceil(GIB)).unwrap_or(u32::MAX),
                internet: vm.caps.internet,
                expires_in_seconds: progress.lease.map(|lease| {
                    u32::try_from(lease.remaining().as_secs())
                        .unwrap_or(u32::MAX)
                        .min(lease.lifetime_seconds)
                }),
            });
        }
        Some(vms)
    }

    /// Let the throwaway VM live for `lifetime_seconds` in all, counted from its
    /// creation. The machine and what runs in it do not notice.
    pub fn extend(&self, id: Id, lifetime_seconds: u32) -> Result<Status, Refused> {
        if !Caps::valid_lifetime(lifetime_seconds) {
            return Err("lifetime_seconds is outside the limits".into());
        }
        self.current(id)?.extend(lifetime_seconds)
    }

    /// Change the lease of the current throwaway VM, as if time had passed.
    #[cfg(test)]
    pub fn edit_lease(&self, edit: impl FnOnce(&mut Lease)) {
        let vm = lock(&self.slot).vm.clone().unwrap();
        edit(lock(&vm.state).lease.as_mut().unwrap());
    }

    /// Start `command` and wait up to `wait` for its end. It keeps running
    /// after that, until its own limit or the VM's end.
    pub fn run(&self, id: Id, command: Command, wait: Duration) -> Result<Report, Failure> {
        if arx_guest::simple::valid_script(&command.script, command.timeout_s).is_err() {
            return Err("script or timeout_seconds is outside the limits".into());
        }
        let run = self.running(id)?.start(command)?;
        run.report(wait).map_err(Failure::late)
    }

    /// What the guest has written to its serial console so far, with the VM's
    /// state at that moment. Only of a VM that starts or runs, and empty until
    /// its machine is there. Neither the agent nor a command is involved.
    pub fn console(&self, id: Id) -> Result<(State, Output), Refused> {
        self.current(id)?.console()
    }

    fn running(&self, id: Id) -> Result<Arc<Vm>, Refused> {
        let vm = self.current(id)?;
        let state = vm.status().state;
        if state != State::Running {
            return Err(Refused(format!("the VM is not running ({})", state.name())));
        }
        Ok(vm)
    }

    fn transfer_dir(&self) -> Result<&TransferDir, Refused> {
        self.transfer
            .as_ref()
            .ok_or_else(|| "file transfer is not enabled in server configuration".into())
    }

    /// One bounded piece of the pinned, public runner distribution. This
    /// route is internal to the worker and has no MCP or transfer directory.
    pub(super) fn put_runner_part(
        &self,
        id: Id,
        path: String,
        source: std::io::Take<File>,
    ) -> Result<(), Failure> {
        let put = Put {
            id: 0,
            path,
            size: source.limit(),
            mode: 0o600,
            as_root: false,
        };
        put.check()?;
        self.running(id)?
            .transfer(move |guest| Ok(guest.put(put, source)?.map_err(Refused)))?;
        Ok(())
    }

    /// Internal to the one-shot worker. No host file, MCP tool, transfer
    /// directory or configurable destination is involved.
    pub(super) fn put_runner_config(
        &self,
        id: Id,
        bytes: zeroize::Zeroizing<Vec<u8>>,
    ) -> Result<(), Failure> {
        let put = Put {
            id: 0,
            path: "/dev/shm/arxcovo-jit".into(),
            size: bytes.len() as u64,
            mode: 0o600,
            as_root: false,
        };
        put.check()?;
        self.running(id)?
            .transfer(move |guest| Ok(guest.put(put, bytes.as_slice())?.map_err(Refused)))?;
        Ok(())
    }

    /// Copy `host_path` to `put.path`, whose size comes from the host file.
    pub fn copy_in(
        self: &Arc<Self>,
        id: Id,
        host_path: &str,
        mut put: Put,
    ) -> Result<Receipt, Failure> {
        self.transfer_dir()?;
        put.check()?;
        parts(host_path)?;
        let (host, host_path) = (self.clone(), host_path.to_owned());
        self.running(id)?.transfer(move |guest| {
            let (file, size) = match host.transfer_dir().and_then(|dir| dir.source(&host_path)) {
                Ok(source) => source,
                Err(refused) => return Ok(Err(refused)),
            };
            put.size = size;
            Ok(guest.put(put, file)?.map_err(Refused))
        })
    }

    /// Copy `get.path` to `host_path`.
    pub fn copy_out(
        self: &Arc<Self>,
        id: Id,
        get: Get,
        host_path: &str,
        overwrite: bool,
    ) -> Result<Receipt, Failure> {
        self.transfer_dir()?;
        get.check()?;
        parts(host_path)?;
        let (host, host_path) = (self.clone(), host_path.to_owned());
        self.running(id)?.transfer(move |guest| {
            let destination = match host.destination(&host_path, overwrite) {
                Ok(destination) => destination,
                Err(refused) => return Ok(Err(refused)),
            };
            Ok(match guest.get(get, &destination.file)? {
                Ok(receipt) => destination.place().map(|()| receipt),
                Err(reason) => Err(Refused(reason)),
            })
        })
    }

    pub(super) fn destination(
        &self,
        host_path: &str,
        overwrite: bool,
    ) -> Result<Destination, Refused> {
        let dir = self.transfer_dir()?;
        let disk = (self.observe)(dir.root())?
            .capacity
            .ok_or("the free disk space is unknown")?;
        policy()
            .disk(disk, 0, MAX_TRANSFER_BYTES)
            .map_err(|_| "not enough free disk above the owner's reserve")?;
        dir.destination(host_path, overwrite)
    }

    /// The running command, or the last finished one.
    pub fn run_status(&self, id: Id, run_id: &str, wait: Duration) -> Result<Report, Refused> {
        let vm = self.current(id)?;
        let run = lock(&vm.run).clone().filter(|run| run.id == run_id);
        let Some(run) = run else {
            return Err(match vm.status().state {
                State::Running => "no such run_id; only the VM's latest command is kept".into(),
                State::Removed(reason) => Refused(format!("the VM is removed: {reason}")),
                state => Refused(format!("the VM is not running ({})", state.name())),
            });
        };
        run.report(wait)
    }

    /// Succeeds only when the machine is gone and its directory removed. Never
    /// for the static VM, whether it runs or not.
    pub fn delete(&self, id: Id) -> Result<(), Failure> {
        if self.fixed.as_ref().is_some_and(|vm| vm.home.id() == id) {
            return Err(KEPT.into());
        }
        let vm = self.current(id)?;
        self.remove(&vm, "deleted on request")
    }

    fn remove(&self, vm: &Vm, reason: &str) -> Result<(), Failure> {
        if vm.is_static() {
            return Err(KEPT.into());
        }
        vm.stop(reason);
        vm.wait(STOP_BUDGET, |state| {
            matches!(state, State::Removed(_) | State::CleanupFailed(_))
        });
        match vm.status().state {
            State::Removed(_) => Ok(()),
            State::CleanupFailed(_) => {
                self.scratch.remove(vm.id).map_err(|error| {
                    eprintln!(
                        "arxd: simple VM {} still not removed: {error:#}",
                        hex::encode(vm.id)
                    );
                    Failure::late(
                        "stopped, but its directory was not removed; see arxd's terminal".into(),
                    )
                })?;
                vm.set(State::Removed(reason.into()));
                Ok(())
            }
            _ => Err(Failure::late(
                "the VM has not stopped yet; try again".into(),
            )),
        }
    }

    pub fn shutdown(&self) -> Result<()> {
        const REASON: &str = "arxd stopped";
        let (vm, fixed) = {
            let mut slot = lock(&self.slot);
            slot.closing = true;
            (slot.vm.clone(), slot.fixed.clone())
        };
        // Both at once: the static VM needs its time.
        if let Some(fixed) = &fixed {
            fixed.stop(REASON);
        }
        let removed = vm.map_or(Ok(()), |vm| self.remove(&vm, REASON));
        let stopped = fixed.map_or(Ok(()), |fixed| Self::halt(&fixed, REASON));
        for ended in [removed, stopped] {
            if let Err(Failure(reason, _)) = ended {
                bail!("{reason}");
            }
        }
        Ok(())
    }
}

/// Ask the guest to shut down and wait for it. False if it has not by the end.
fn shut_down(machine: &mut launcher::Machine) -> Result<bool> {
    machine.hang_up()?;
    let deadline = Instant::now() + SHUTDOWN_BUDGET;
    while !machine.exited()? {
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(TICK);
    }
    Ok(true)
}

impl State {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::CleanupFailed(_) => "cleanup_failed",
            Self::Removed(_) => "removed",
            Self::Stopped(_) => "stopped",
        }
    }
}

impl Vm {
    fn new(
        id: Id,
        caps: Caps,
        image: &Arc<Image>,
        lease: Option<Lease>,
        disk_bytes: u64,
        state: State,
    ) -> Arc<Self> {
        Arc::new(Self {
            id,
            caps,
            image: image.clone(),
            disk_bytes,
            resident: AtomicU64::new(0),
            guest: Mutex::default(),
            run: Mutex::default(),
            health: Mutex::default(),
            state: Mutex::new(Progress {
                state,
                lease,
                stop: None,
                console: None,
                log: None,
                transferring: false,
            }),
            changed: Condvar::new(),
        })
    }

    /// One run of the static VM.
    fn fixed(
        config: &StaticVmConfig,
        home: &Home,
        image: &Arc<Image>,
        disk_bytes: u64,
        state: State,
    ) -> Arc<Self> {
        let caps = Caps {
            vcpus: config.vcpus,
            memory_mib: config.memory_mib,
            lifetime_seconds: 0,
            internet: config.internet,
            ingress: !config.forwards.is_empty(),
            kept: true,
        };
        Self::new(home.id(), caps, image, None, disk_bytes, state)
    }

    fn is_static(&self) -> bool {
        self.caps.kept
    }

    /// For arxd's terminal.
    fn label(&self) -> String {
        let kind = if self.is_static() { "static" } else { "simple" };
        format!("{kind} VM {}", hex::encode(self.id))
    }

    /// What a VM comes to when its agent is lost.
    fn fate(&self) -> &'static str {
        if self.is_static() {
            "stopped"
        } else {
            "removed"
        }
    }

    /// For every state from the VM's end on, so its console is closed.
    fn set(&self, state: State) {
        {
            let mut progress = lock(&self.state);
            progress.state = state;
            progress.console = None;
        }
        self.changed.notify_all();
    }

    /// Never moves a VM that is already stopping back to running.
    fn running(&self) {
        let mut progress = lock(&self.state);
        if progress.state == State::Starting {
            progress.state = State::Running;
        }
        self.changed.notify_all();
    }

    /// It runs, and nothing has asked it to stop.
    fn goes_on(&self) -> bool {
        let progress = lock(&self.state);
        progress.state == State::Running && progress.stop.is_none()
    }

    /// The first reason stays, and is returned.
    fn stop(&self, reason: &str) -> String {
        lock(&self.state).stop(reason).to_owned()
    }

    /// Never shortens the lease, and never brings back a VM that has expired or
    /// has been asked to stop, whether or not its thread has noticed yet.
    fn extend(&self, lifetime_seconds: u32) -> Result<Status, Refused> {
        let mut progress = lock(&self.state);
        if progress.lease.is_none() {
            return Err("the static VM has no lifetime to extend".into());
        }
        if !matches!(progress.state, State::Starting | State::Running) {
            let state = progress.state.name();
            return Err(Refused(format!("the VM is not running ({state})")));
        }
        progress.expire();
        if let Some(reason) = &progress.stop {
            return Err(Refused(format!("the VM is being removed: {reason}")));
        }
        if let Some(lease) = &mut progress.lease {
            let present = lease.lifetime_seconds;
            let Some(more) = lifetime_seconds.checked_sub(present) else {
                return Err(Refused(format!(
                    "the VM's lifetime is {present} seconds already and cannot be shortened"
                )));
            };
            let more = Duration::from_secs(more.into());
            lease.lifetime_seconds = lifetime_seconds;
            lease.wall += more;
            lease.monotonic += more;
        }
        Ok(self.describe(&progress))
    }

    fn console(&self) -> Result<(State, Output), Refused> {
        // Held until the text is copied, so the VM's end cannot begin before.
        let progress = lock(&self.state);
        if !matches!(progress.state, State::Starting | State::Running) {
            let state = progress.state.name();
            return Err(Refused(format!("the VM is not running ({state})")));
        }
        if let Some(reason) = &progress.stop {
            let fate = self.fate();
            return Err(Refused(format!("the VM is being {fate}: {reason}")));
        }
        let output = progress.console.as_ref().map_or_else(
            || Output {
                text: String::new(),
                truncated: false,
            },
            Tail::output,
        );
        Ok((progress.state.clone(), output))
    }

    /// The connection, from the one command or transfer that may use it.
    fn take_guest(&self, latest: Option<&Run>) -> Result<Guest, Refused> {
        if let Some(run) = latest
            && run.is_running()
        {
            return Err(Refused(format!(
                "another command is still running (run_id {}); wait for it with simple_vm_run_status",
                run.id
            )));
        }
        if lock(&self.state).transferring {
            return Err("a file transfer is still running; try again when it has ended".into());
        }
        lock(&self.guest)
            .take()
            .ok_or_else(|| "the VM is not running".into())
    }

    fn transferred(&self) {
        lock(&self.state).transferring = false;
        self.changed.notify_all();
    }

    /// Lend the connection to `work` on a thread of its own and wait for it.
    /// An outer error of `work` leaves the exchange in an unknown state and
    /// ends the VM; an inner one is only a refusal.
    fn transfer(
        self: &Arc<Self>,
        work: impl FnOnce(&mut Guest) -> Result<Result<Receipt, Refused>> + Send + 'static,
    ) -> Result<Receipt, Failure> {
        let fate = self.fate();
        let lost = move |reason: String| {
            Failure::late(Refused(format!(
                "the transfer did not finish and the VM is being {fate}: {reason}"
            )))
        };
        let mut guest = {
            // Held until the transfer is on record, so no command can start.
            let latest = lock(&self.run);
            let guest = self.take_guest(latest.as_deref())?;
            lock(&self.state).transferring = true;
            guest
        };
        let (sender, ended) = mpsc::channel();
        let vm = self.clone();
        std::thread::Builder::new()
            .name("simple-vm-transfer".into())
            .spawn(move || {
                // A panic must not leave the VM waiting for this transfer.
                let work = std::panic::AssertUnwindSafe(|| work(&mut guest));
                let result = std::panic::catch_unwind(work)
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("internal error")));
                let result = match result {
                    Ok(result) => {
                        *lock(&vm.guest) = Some(guest);
                        result.map_err(Failure::from)
                    }
                    Err(error) => Err(lost(vm.stop(&format!("{LOST}: {error}")))),
                };
                vm.transferred();
                let _ = sender.send(result);
            })
            .map_err(|error| {
                self.transferred();
                self.stop("no thread for a transfer");
                Failure::late(Refused(format!("{error}; the VM is being {fate}")))
            })?;
        // A guest that has stopped reading would hold the thread forever.
        // Without its machine the connection ends, and with it the thread.
        ended
            .recv_timeout(TRANSFER_BUDGET)
            .unwrap_or_else(|_| Err(lost(self.stop(&format!("{LOST}: no answer in time")))))
    }

    /// Hand the connection to a new thread for the length of one command.
    fn start(self: &Arc<Self>, command: Command) -> Result<Arc<Run>, Failure> {
        let mut latest = lock(&self.run);
        let id = Run::new_id()?;
        let mut guest = self.take_guest(latest.as_deref())?;
        let run = Arc::new(Run::new(id, guest.begin(), self.fate()));
        let (vm, started) = (self.clone(), run.clone());
        std::thread::Builder::new()
            .name("simple-vm-run".into())
            .spawn(move || {
                let result = guest.run(&command).map_err(|error| {
                    // The exchange is in an unknown state, so the VM is of no
                    // more use.
                    vm.stop(&format!("{LOST}: {error}"))
                });
                if result.is_ok() {
                    *lock(&vm.guest) = Some(guest);
                }
                started.finish(result);
            })
            .map_err(|error| {
                self.stop("no thread for a command");
                Failure::late(Refused(format!("{error}; the VM is being {}", self.fate())))
            })?;
        *latest = Some(run.clone());
        Ok(run)
    }

    fn keep_log(&self, machine: &launcher::Machine) {
        lock(&self.state).log = Some(machine.console());
    }

    fn wait(&self, budget: Duration, done: impl Fn(&State) -> bool) {
        self.wait_for(budget, |progress| done(&progress.state));
    }

    fn wait_for(&self, budget: Duration, done: impl Fn(&Progress) -> bool) {
        let _unused = self
            .changed
            .wait_timeout_while(lock(&self.state), budget, |progress| !done(progress));
    }

    fn status(&self) -> Status {
        self.describe(&lock(&self.state))
    }

    fn describe(&self, progress: &Progress) -> Status {
        let mut caps = self.caps;
        if let Some(lease) = &progress.lease {
            caps.lifetime_seconds = lease.lifetime_seconds;
        }
        Status {
            id: self.id,
            caps,
            image: self.image.name.clone(),
            state: progress.state.clone(),
            expires_in: progress
                .lease
                .map(|lease| lease.remaining())
                .unwrap_or_default(),
            log: progress.log.clone(),
        }
    }
}
