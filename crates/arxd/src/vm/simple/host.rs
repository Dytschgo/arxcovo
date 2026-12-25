//! One VM at a time, from creation to confirmed removal. One thread owns the
//! machine and its directory for the VM's whole life; callers only ask it to
//! stop and wait for the outcome.
use super::{
    Caps, IMAGE_LENGTH, IMAGE_SHA256,
    command::{Report, Run},
    config::Settings,
    guest::{Command, Guest},
    launcher,
    scratch::{DISK, SEED, Scratch, VARS, empty_overlay},
    seed,
};
use crate::vm::{Capacity, HostObservation, Id, Refusal, Resources, VmPolicy};
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant, SystemTime},
};

const MIB: u64 = 1024 * 1024;
pub(super) const GIB: u64 = 1024 * MIB;
/// The sparse disk's fixed virtual size, which its host file cannot outgrow
/// by more than qcow2 metadata.
pub(super) const DISK_BYTES: u64 = 20 * GIB;
/// Seed, firmware variables and qcow2 metadata on top of the disk itself.
const EXTRA_BYTES: u64 = 128 * MIB;
const MAX_AGENT: u64 = 32 * MIB;
const BOOT_BUDGET: Duration = Duration::from_mins(4);
const STOP_BUDGET: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_millis(100);
const LOST: &str = "lost the guest agent";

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

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum State {
    Starting,
    Running,
    Stopping,
    /// The machine is gone but its directory is not. Blocks a new VM.
    CleanupFailed(String),
    Removed(String),
}

struct Vm {
    id: Id,
    caps: Caps,
    expires: SystemTime,
    /// Absent while a command runs: its thread owns the connection.
    guest: Mutex<Option<Guest>>,
    /// The running command, or the last finished one.
    run: Mutex<Option<Arc<Run>>>,
    state: Mutex<Progress>,
    changed: Condvar,
}

struct Progress {
    state: State,
    /// Set once: why the owning thread must stop the machine.
    stop: Option<String>,
    /// Console tail of a machine that ended on its own.
    log: Option<String>,
}

#[derive(Debug)]
pub(super) struct Status {
    pub id: Id,
    pub caps: Caps,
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

#[derive(Default)]
struct Slot {
    vm: Option<Arc<Vm>>,
    closing: bool,
}

type Observe = fn(&Scratch) -> Result<HostObservation>;

pub(super) struct Host {
    settings: Settings,
    observe: Observe,
    scratch: Scratch,
    slot: Mutex<Slot>,
    /// One daemon per state directory, held until this process ends.
    _lock: File,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(super) fn verify_image(mut image: impl Read, length: u64, sha256: &str) -> Result<()> {
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 1024 * 1024];
    let mut total = 0;
    loop {
        let count = image.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        ensure!(total <= length, "the image is not the pinned Ubuntu image");
        hash.update(&buffer[..count]);
    }
    ensure!(
        total == length && hex::encode(hash.finalize()) == sha256,
        "the image is not the pinned Ubuntu image"
    );
    Ok(())
}

fn new_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join(name))?
        .write_all(bytes)?;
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

fn observe(scratch: &Scratch) -> Result<HostObservation> {
    let mut system = sysinfo::System::new();
    system.refresh_memory();
    Ok(HostObservation {
        // The owner starts this mode by hand; it never runs unattended.
        owner_idle: Some(true),
        logical_cpus: Some(u32::try_from(std::thread::available_parallelism()?.get())?),
        available_ram: Some(system.available_memory()),
        capacity: Some(Capacity {
            free_bytes: scratch.free_bytes()?,
            managed_bytes: 0,
        }),
    })
}

pub(super) fn admit(caps: Caps, observed: HostObservation) -> Result<(), Refused> {
    if !caps.valid() {
        return Err("vcpus, memory_mib or lifetime_seconds is outside the limits".into());
    }
    let resources = Resources {
        vcpus: caps.vcpus,
        guest_ram: u64::from(caps.memory_mib) * MIB,
        overhead_ram: 512 * MIB,
    };
    policy()
        .host(observed, resources)
        .and_then(|capacity| policy().disk(capacity, 0, DISK_BYTES + EXTRA_BYTES))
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
    /// Takes the state directory, checks the image and removes what a crashed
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
        let lock = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(state_dir.join("lock"))
            .context("cannot open the state lock")?;
        ensure!(
            lock.try_lock().is_ok(),
            "another arxd already uses this state_dir"
        );
        let host = Self {
            settings,
            observe,
            scratch: Scratch::open(state_dir)?,
            slot: Mutex::default(),
            _lock: lock,
        };
        for id in host.scratch.leftovers()? {
            let deadline = Instant::now() + Duration::from_secs(5);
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

    pub fn create(self: &Arc<Self>, caps: Caps) -> Result<Status, Refused> {
        let mut slot = lock(&self.slot);
        if slot.closing {
            return Err("arxd is shutting down".into());
        }
        if let Some(vm) = &slot.vm
            && !matches!(lock(&vm.state).state, State::Removed(_))
        {
            return Err("only one VM at a time; delete the current one first".into());
        }
        admit(caps, (self.observe)(&self.scratch)?)?;
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| Refused("no randomness for an ID".into()))?;
        let vm = Arc::new(Vm {
            id,
            caps,
            expires: SystemTime::now() + caps.lifetime(),
            guest: Mutex::default(),
            run: Mutex::default(),
            state: Mutex::new(Progress {
                state: State::Starting,
                stop: None,
                log: None,
            }),
            changed: Condvar::new(),
        });
        let (host, owned) = (self.clone(), vm.clone());
        std::thread::Builder::new()
            .name("simple-vm".into())
            .spawn(move || host.own(&owned))?;
        let status = vm.status();
        slot.vm = Some(vm);
        Ok(status)
    }

    /// The owning thread, from the first file to the last.
    fn own(&self, vm: &Arc<Vm>) {
        let name = hex::encode(vm.id);
        eprintln!("arxd: simple VM {name} starting");
        // A panic must not skip the removal below; the machine itself is
        // killed by the guard in `live`.
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.live(vm)))
            .unwrap_or_else(|_| Err(anyhow::anyhow!("internal error")));
        let reason = ended.unwrap_or_else(|error| {
            eprintln!("arxd: simple VM {name} failed: {error:#}");
            "it failed to start or run; arxd's terminal has the details".into()
        });
        vm.set(State::Stopping);
        // Neither lock is ever held while a command runs. Its thread ends by
        // itself, because the machine and with it the connection are gone.
        *lock(&vm.guest) = None;
        *lock(&vm.run) = None;
        match self.scratch.remove(vm.id) {
            Ok(()) => {
                eprintln!("arxd: simple VM {name} removed: {reason}");
                vm.set(State::Removed(reason));
            }
            Err(error) => {
                eprintln!("arxd: simple VM {name} is stopped but not removed: {error:#}");
                vm.set(State::CleanupFailed(reason));
            }
        }
    }

    fn live(&self, vm: &Arc<Vm>) -> Result<String> {
        struct Kill(launcher::Machine);
        impl Drop for Kill {
            fn drop(&mut self) {
                let _ = self.0.kill();
            }
        }

        let started = Instant::now();
        let dir = self.scratch.create(vm.id)?;
        let agent = read_bounded(&self.settings.guest_agent, MAX_AGENT)?;
        new_file(&dir, SEED, &seed::render(vm.id, &agent)?)?;
        new_file(
            &dir,
            VARS,
            &read_bounded(&self.settings.firmware_vars, 4 * MIB)?,
        )?;
        new_file(&dir, DISK, &empty_overlay(DISK_BYTES))?;
        let (machine, mut guest) = launcher::launch(&self.settings, &dir, vm.caps)?;
        let mut machine = Kill(machine);

        let greeted = vm.clone();
        std::thread::spawn(move || match guest.ready(started + BOOT_BUDGET) {
            Ok(()) => {
                eprintln!(
                    "arxd: simple VM {} running after {:.1} s",
                    hex::encode(greeted.id),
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
            if let Some(reason) = stop {
                machine.0.kill()?;
                if reason.starts_with("boot failed") || reason.starts_with(LOST) {
                    vm.keep_log(machine.0.log());
                }
                return Ok(reason);
            }
            if machine.0.exited()? {
                vm.keep_log(machine.0.log());
                return Ok("the guest shut down or QEMU exited".into());
            }
            // Wall clock and monotonic time: a suspended host still expires.
            if SystemTime::now() >= vm.expires || started.elapsed() >= vm.caps.lifetime() {
                vm.stop("lifetime limit reached");
            }
            std::thread::sleep(TICK);
        }
    }

    fn current(&self, id: Id) -> Result<Arc<Vm>, Refused> {
        lock(&self.slot)
            .vm
            .clone()
            .filter(|vm| vm.id == id)
            .ok_or_else(|| "no such simple-mode VM".into())
    }

    /// The current VM, or the last one with the reason it ended.
    pub fn status(&self, wait: Duration) -> Option<Status> {
        let vm = lock(&self.slot).vm.clone()?;
        vm.wait(wait, |state| *state != State::Starting);
        Some(vm.status())
    }

    /// Start `command` and wait up to `wait` for its end. It keeps running
    /// after that, until its own limit or the VM's end.
    pub fn run(&self, id: Id, command: Command, wait: Duration) -> Result<Report, Refused> {
        if arx_guest::simple::valid_script(&command.script, command.timeout_s).is_err() {
            return Err("script or timeout_seconds is outside the limits".into());
        }
        let vm = self.current(id)?;
        let state = vm.status().state;
        if state != State::Running {
            return Err(Refused(format!("the VM is not running ({})", state.name())));
        }
        vm.start(command)?.report(wait)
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

    /// Succeeds only when the machine is gone and its directory removed.
    pub fn delete(&self, id: Id) -> Result<(), Refused> {
        let vm = self.current(id)?;
        self.remove(&vm, "deleted on request")
    }

    fn remove(&self, vm: &Vm, reason: &str) -> Result<(), Refused> {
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
                    Refused(
                        "stopped, but its directory was not removed; see arxd's terminal".into(),
                    )
                })?;
                vm.set(State::Removed(reason.into()));
                Ok(())
            }
            _ => Err("the VM has not stopped yet; try again".into()),
        }
    }

    pub fn shutdown(&self) -> Result<()> {
        let vm = {
            let mut slot = lock(&self.slot);
            slot.closing = true;
            slot.vm.clone()
        };
        if let Some(vm) = vm
            && let Err(Refused(reason)) = self.remove(&vm, "arxd stopped")
        {
            bail!("{reason}");
        }
        Ok(())
    }
}

impl State {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::CleanupFailed(_) => "cleanup_failed",
            Self::Removed(_) => "removed",
        }
    }
}

impl Vm {
    fn set(&self, state: State) {
        lock(&self.state).state = state;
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

    /// The first reason stays, and is returned.
    fn stop(&self, reason: &str) -> String {
        lock(&self.state)
            .stop
            .get_or_insert_with(|| reason.to_owned())
            .clone()
    }

    /// Hand the connection to a new thread for the length of one command.
    fn start(self: &Arc<Self>, command: Command) -> Result<Arc<Run>, Refused> {
        let mut latest = lock(&self.run);
        if let Some(run) = &*latest
            && run.is_running()
        {
            return Err(Refused(format!(
                "another command is still running (run_id {}); wait for it with simple_vm_run_status",
                run.id
            )));
        }
        let id = Run::new_id()?;
        let mut guest = lock(&self.guest)
            .take()
            .ok_or_else(|| Refused("the VM is not running".into()))?;
        let run = Arc::new(Run::new(id, guest.begin()));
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
                Refused(format!("{error}; the VM is being removed"))
            })?;
        *latest = Some(run.clone());
        Ok(run)
    }

    fn keep_log(&self, log: String) {
        lock(&self.state).log = Some(log);
    }

    fn wait(&self, budget: Duration, done: impl Fn(&State) -> bool) {
        let _unused = self
            .changed
            .wait_timeout_while(lock(&self.state), budget, |progress| !done(&progress.state));
    }

    fn status(&self) -> Status {
        let progress = lock(&self.state);
        Status {
            id: self.id,
            caps: self.caps,
            state: progress.state.clone(),
            expires_in: self
                .expires
                .duration_since(SystemTime::now())
                .unwrap_or_default(),
            log: progress.log.clone(),
        }
    }
}
