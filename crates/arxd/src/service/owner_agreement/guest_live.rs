//! Only the sealed proof guest runs these three test-linked entry points.
//! The launcher provides an immutable root, a one-shot unit per identity,
//! an outer runtime cutoff, and the candidate's private duplex virtio port.
#![forbid(unsafe_code)]

use super::*;
use guest_manager::{GuestManager, Launch, Measurement, Session};
use native_transport::{Monotonic, Pidfd};
use roles::{Boot, GuestBoot, Supervisor, provider::Scope};
use std::{
    cell::{Cell, RefCell},
    fs::{self, File},
    io::ErrorKind,
    os::{
        fd::AsFd,
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::Path,
    time::Duration,
};
use view::Enrollment;

const SECOND: Ns = 1_000_000_000;
const HORIZON: Ns = 150 * SECOND;
const EXCHANGE: &str = "/run/arxcovo-account-proof/exchange.sock";

// Each sealed unit reports its own startup refusal through process status.
// PID 1 already logs that status. Nothing is written to the proof port.
// Keep the order in sync with boots.py. Codes 4..=99 exclude libtest panic
// (101), success, generic failure and systemd's own setup failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Gate {
    Entry,
    ExecGuard,
    BusSocket,
    BootId,
    Mounts,
    Handles,
    Accounts,
    Userdb,
    Packages,
    Units,
    CandidateHash,
    GnuHash,
    Recheck,
    BusDiscovery,
    Manager,
    Port,
}

impl Gate {
    fn failure_status(self, now: Observation<Ns>) -> i32 {
        // Sample only after refusal. The bucket describes the guest boot
        // clock at observation, not the cause of the error or host time.
        let bucket = match now {
            Ok(ns) if ns < 5 * SECOND => 0,
            Ok(ns) if ns < 30 * SECOND => 1,
            Ok(ns) if ns < 60 * SECOND => 2,
            Ok(ns) if ns < HORIZON => 3,
            Ok(_) => 4,
            Err(_) => 5,
        };
        4 + 6 * i32::from(self as u8) + bucket
    }
}

fn require(accepted: bool) -> Observation<()> {
    accepted.then_some(()).ok_or(Missing)
}

fn before(limit: Ns) -> Observation<Ns> {
    let now = Monotonic.now()?;
    require(now < limit)?;
    Ok(now)
}

fn await_socket(path: &str, limit: Ns) -> Observation<()> {
    loop {
        before(limit)?;
        match fs::symlink_metadata(path) {
            Ok(metadata) => return require(metadata.file_type().is_socket()),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => return Err(Missing),
        }
    }
}

// ADR 0101 option 1: the lookup service's dedicated static, locked
// non-login identity. dbus-daemon must resolve it from the fixed records.
const LOOKUP: u32 = 982;

// Each unit admits only its exact static UID=GID pair. A matched lookup pair
// in systemd's dynamic range (a DynamicUser= allocation) has its own label.
// All other rejected pairs (including mismatched IDs) keep the entry refusal.
fn entry(user: u32, uid: u32, gid: u32, detail: &Cell<Option<i32>>) -> Observation<()> {
    if user == LOOKUP && uid == gid && (61184..=65519).contains(&uid) {
        detail.set(Some(100));
    }
    require(user != 0 && uid == user && gid == user)
}

fn startup(user: u32, gate: &Cell<Gate>, detail: &Cell<Option<i32>>) -> Observation<Ns> {
    let uid = rustix::process::getuid().as_raw();
    entry(user, uid, rustix::process::getgid().as_raw(), detail)?;
    gate.set(Gate::ExecGuard);
    exec_guard::lock()?;
    // Use the shared boot clock. An earlier start must never give
    // the observer a shorter horizon than either of its subjects.
    gate.set(Gate::BusSocket);
    let limit = HORIZON;
    await_socket("/run/dbus/system_bus_socket", limit)?;
    Ok(limit)
}

// PID 1 identifies the main process and invocation. The independently
// measured read-only image fixes the entire unit and its only entry point.
// Both subjects lock out any further exec before creating their sockets.
// Every copy shares the role's one persistent identity session. A refused
// or overlapping identification leaves it closed for the rest of the boot.
#[derive(Clone, Copy)]
struct Subject<'a> {
    view: &'a Enrollment,
    local: Role,
    bus: Id,
    owner: &'a str,
    session: &'a RefCell<Session>,
}

impl Subject<'_> {
    fn pins(&self) -> Pins<'_> {
        self.view.pins(self.bus, self.owner.to_owned())
    }
}

impl Measurement for Subject<'_> {
    fn measure(&mut self, original: &Pidfd, until: Ns) -> Observation<Launch> {
        self.view.recheck(until)?;
        let task = original.live(until)?;
        let pins = self.pins();
        let (role, unit, launch) = match self.local {
            Role::Candidate => (Role::Service, &pins.service, pins.view.service_launch),
            Role::Service => (Role::Candidate, &pins.candidate, pins.view.candidate_launch),
        };
        let invocation = self
            .session
            .try_borrow_mut()
            .map_err(|_| Missing)?
            .identify(original, &unit.id, until)?;
        require(task == original.live(until)?)?;
        Ok(Launch {
            backing: self.view.backing(),
            definition: unit.definition,
            peer: Peer {
                role,
                epoch: pins.view.epoch,
                launch,
                policy: pins.view.policy,
                pidfs: task.pidfs,
                invocation,
            },
        })
    }
}

impl Evidence<Pidfd> for Subject<'_> {
    type Deadline = deadline::Deadline;
    type Pin = Pidfd;

    fn enforce(&mut self, role: Role, until: Ns) -> Observation<Self::Deadline> {
        require(role == self.local)?;
        sync::enforce(role, until)
    }

    fn backing(&mut self, role: Role, until: Ns) -> Observation<Backing> {
        require(role == self.local)?;
        self.view.recheck(until)?;
        Ok(self.view.backing())
    }

    fn launches(&mut self, until: Ns) -> Observation<Launches> {
        self.view.recheck(until)?;
        let v = self.pins().view;
        Ok(Launches {
            epoch: v.epoch,
            candidate: v.candidate_launch,
            service: v.service_launch,
        })
    }

    fn pin(&mut self, original: &Pidfd, until: Ns) -> Observation<Self::Pin> {
        original.live(until)?;
        Ok(original.clone())
    }

    fn peer(&mut self, pin: &Self::Pin, original: Option<&Pidfd>, until: Ns) -> Observation<Peer> {
        if let Some(current) = original {
            require(pin.live(until)? == current.live(until)?)?;
        }
        Ok(self.measure(pin, until)?.peer)
    }
}

struct Schedule<'a> {
    subject: Subject<'a>,
    horizon: Ns,
}

impl Supervisor for Schedule<'_> {
    fn start(
        &mut self,
        role: Role,
        boot: Boot,
        view: View<'_>,
        backing: Backing,
    ) -> Observation<()> {
        let local = self.subject;
        require(
            role == local.local
                && boot == local.view.boot()
                && view == local.pins().view
                && backing == local.view.backing(),
        )?;
        local.view.recheck(self.horizon)?;
        Stage::WaitMonitor.check(await_socket(sync::READY_PATH, self.horizon))?;
        if role == Role::Candidate {
            Stage::WaitWitness.check(await_socket(
                "/run/arxcovo-observer/scope.sock",
                self.horizon,
            ))?;
            Stage::WaitLookup.check(await_socket(EXCHANGE, self.horizon))?;
        }
        Ok(())
    }

    fn cutoff(&mut self, _: Operation) -> Observation<Ns> {
        // The service must start listening before it knows the client's
        // challenge. Its external monitor tightens immediately on decode.
        let now = before(self.horizon)?;
        match self.subject.local {
            Role::Candidate => {
                let until = now.checked_add(45 * SECOND).ok_or(Missing)?;
                require(until < self.horizon)?;
                Ok(until)
            }
            Role::Service => Ok(self.horizon),
        }
    }

    fn finish(&mut self, last: Scope) -> Observation<()> {
        require(last.role == self.subject.local && last.call.operation == Operation::Preflight)?;
        self.subject.view.recheck(last.call.deadline_ns)?;
        sync::finish(last)
    }
}

fn run(role: Role, horizon: Ns, gate: &Cell<Gate>, detail: &Cell<Option<i32>>) -> Checked<()> {
    let view = Enrollment::read(horizon, gate)?;
    gate.set(Gate::BusDiscovery);
    let (bus, owner) = match role {
        Role::Candidate => guest_manager::discover(horizon)?,
        Role::Service => {
            let (result, status) =
                guest_manager::trace::capture(|| guest_manager::discover(horizon));
            detail.set(status);
            result?
        }
    };
    gate.set(Gate::Manager);
    let session = RefCell::new(Session::connect(bus, &owner, horizon)?);
    let subject = Subject {
        view: &view,
        local: role,
        bus,
        owner: &owner,
        session: &session,
    };
    let pins = subject.pins();
    let backing = view.backing();
    let manager = GuestManager::connect(role, &pins, backing, subject, horizon)?;
    let mut schedule = Schedule { subject, horizon };
    let guest = GuestBoot {
        pins,
        backing,
        manager,
        evidence: subject,
        observe: |scope| witness::remote(&view, scope),
    };
    match role {
        Role::Candidate => {
            gate.set(Gate::Port);
            let fd = std::io::stdin()
                .as_fd()
                .try_clone_to_owned()
                .map_err(|_| Missing)?;
            let mut port = File::from(fd);
            let metadata = port.metadata().map_err(|_| Missing)?;
            let device = fs::symlink_metadata("/dev/vport0p1").map_err(|_| Missing)?;
            require(
                device.file_type().is_char_device()
                    && metadata.dev() == device.dev()
                    && metadata.ino() == device.ino()
                    && device.rdev() == metadata.rdev(),
            )?;
            guest.candidate_on(&mut port, view.boot(), &mut schedule)
        }
        Role::Service => guest.service(view.boot(), &mut schedule),
    }
}

fn sealed(
    program: &str,
    user: u32,
    run: impl FnOnce(Ns, &Cell<Gate>, &Cell<Option<i32>>) -> Checked<()>,
) -> Checked<()> {
    // Ordinary libtest invocations must return before any guest setup or
    // process-wide exit. Only the fixed PID 1 launch can report a status.
    require(
        fs::read_link("/proc/self/exe").map_err(|_| Missing)? == Path::new(program)
            && rustix::process::getppid() == Some(rustix::process::Pid::INIT),
    )?;
    let gate = Cell::new(Gate::Entry);
    let detail = Cell::new(None);
    let (result, refusal) =
        diagnostic::track(|| run(startup(user, &gate, &detail)?, &gate, &detail));
    if result.is_err() {
        // Lookup detail replaces the clock bucket only on the two refined
        // startup refusals. Successful discovery cannot mask a later error.
        std::process::exit(
            refusal
                .map(Stage::status)
                .or(detail.get())
                .unwrap_or_else(|| gate.get().failure_status(Monotonic.now())),
        );
    }
    result
}

#[test]
#[ignore = "requires sealed paired NSS guest, PID 1 and private virtio port"]
fn candidate() -> Checked<()> {
    sealed(
        "/usr/libexec/arxcovo/candidate",
        980,
        |until, gate, detail| run(Role::Candidate, until, gate, detail),
    )
}

#[test]
#[ignore = "requires sealed paired NSS guest and the static lookup identity"]
fn lookup() -> Checked<()> {
    sealed("/usr/libexec/arxcovo/gnu", LOOKUP, |until, gate, detail| {
        run(Role::Service, until, gate, detail)
    })
}

#[test]
#[ignore = "requires sealed paired NSS guest and both authenticated subjects"]
fn observer() -> Checked<()> {
    sealed("/usr/libexec/arxcovo/gnu", 981, |until, gate, _| {
        let view = Enrollment::read(until, gate)?;
        gate.set(Gate::BusDiscovery);
        let (bus, owner) = guest_manager::discover(until)?;
        let pins = view.pins(bus, owner);
        Stage::ObserverListen.enter();
        let monitors = sync::Monitors::start(view.boot(), until)?;
        let last = witness::serve(&view, &pins, until)?;
        view.recheck(last.call.deadline_ns)?;
        monitors.complete(last)?;
        Ok(())
    })
}

#[test]
fn lookup_identity_labels_admit_only_the_exact_static_pair() {
    assert_eq!(LOOKUP, 982);
    for (uid, gid, allowed, status) in [
        (982, 982, true, None),
        (0, 0, false, None),
        (1, 1, false, None),
        (980, 980, false, None),
        (981, 981, false, None),
        (983, 983, false, None),
        (1061, 1061, false, None),
        (61183, 61183, false, None),
        (61184, 61184, false, Some(100)),
        (62000, 62000, false, Some(100)),
        (65519, 65519, false, Some(100)),
        (65520, 65520, false, None),
        (65534, 65534, false, None),
        (982, 983, false, None),
        (982, 0, false, None),
        (0, 982, false, None),
        (982, 61184, false, None),
        (61184, 61185, false, None),
    ] {
        let detail = Cell::new(None);
        assert_eq!(
            entry(LOOKUP, uid, gid, &detail).is_ok(),
            allowed,
            "{uid}:{gid}"
        );
        assert_eq!(detail.get(), status, "{uid}:{gid}");
    }
    let fixed = Cell::new(None);
    assert!(entry(980, 980, 980, &fixed).is_ok());
    assert!(entry(981, 981, 981, &fixed).is_ok());
    assert!(entry(981, 980, 980, &fixed).is_err());
    assert!(entry(980, 61184, 61184, &fixed).is_err());
    assert!(entry(0, 0, 0, &fixed).is_err());
    assert_eq!(fixed.get(), None);
}

#[test]
fn ordinary_test_binary_refuses_before_guest_setup() {
    for role in [candidate, lookup, observer] {
        assert_eq!(role(), Err(Stop::Missing));
    }
}

#[test]
fn failure_status_separates_elapsed_buckets_and_unavailable_clock() {
    let gates = [
        Gate::Entry,
        Gate::ExecGuard,
        Gate::BusSocket,
        Gate::BootId,
        Gate::Mounts,
        Gate::Handles,
        Gate::Accounts,
        Gate::Userdb,
        Gate::Packages,
        Gate::Units,
        Gate::CandidateHash,
        Gate::GnuHash,
        Gate::Recheck,
        Gate::BusDiscovery,
        Gate::Manager,
        Gate::Port,
    ];
    let mut expected = 4;
    for gate in gates {
        for now in [
            Ok(0),
            Ok(5 * SECOND),
            Ok(30 * SECOND),
            Ok(60 * SECOND),
            Ok(150 * SECOND),
            Err(Missing),
        ] {
            assert_eq!(gate.failure_status(now), expected);
            expected += 1;
        }
    }
    assert_eq!(expected, 100);
    assert_eq!(Gate::CandidateHash.failure_status(Ok(HORIZON - 1)), 67);
    assert_eq!(Gate::CandidateHash.failure_status(Ok(HORIZON)), 68);
    assert_eq!(Gate::GnuHash.failure_status(Ok(Ns::MAX)), 74);
}
