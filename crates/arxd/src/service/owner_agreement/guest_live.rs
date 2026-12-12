//! Only the sealed proof guest runs these three test-linked entry points.
//! The launcher provides an immutable root, a one-shot unit per identity,
//! an outer runtime cutoff, and the candidate's private duplex virtio port.
#![forbid(unsafe_code)]

use super::*;
use guest_manager::{GuestManager, Launch, Measurement};
use native_transport::{Monotonic, Pidfd};
use roles::{Boot, GuestBoot, Supervisor, provider::Scope};
use std::{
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
const EXCHANGE: &str = "/run/arxcovo-account-proof/exchange.sock";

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

fn startup(program: &str, user: Option<u32>) -> Observation<Ns> {
    // Refuse normal test hosts before any guest I/O or process restrictions.
    let uid = rustix::process::getuid().as_raw();
    require(
        fs::read_link("/proc/self/exe").map_err(|_| Missing)? == Path::new(program)
            && rustix::process::getppid() == Some(rustix::process::Pid::INIT)
            && user.map_or_else(
                || (61184..=65519).contains(&uid),
                |expected| uid == expected,
            )
            && rustix::process::getgid().as_raw() == uid,
    )?;
    exec_guard::lock()?;
    // Use the shared boot clock. An earlier start must never give
    // the observer a shorter horizon than either of its subjects.
    let limit = 90 * SECOND;
    await_socket("/run/dbus/system_bus_socket", limit)?;
    Ok(limit)
}

// PID 1 identifies the main process and invocation. The independently
// measured read-only image fixes the entire unit and its only entry point.
// Both subjects lock out any further exec before creating their sockets.
#[derive(Clone, Copy)]
struct Subject<'a> {
    view: &'a Enrollment,
    local: Role,
    bus: Id,
    owner: &'a str,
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
        let invocation = guest_manager::identify(original, &unit.id, until)?;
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
        await_socket(sync::READY_PATH, self.horizon)?;
        if role == Role::Candidate {
            await_socket("/run/arxcovo-observer/scope.sock", self.horizon)?;
            await_socket(EXCHANGE, self.horizon)?;
        }
        Ok(())
    }

    fn cutoff(&mut self, _: Operation) -> Observation<Ns> {
        // The service must start listening before it knows the client's
        // challenge. Its external monitor tightens immediately on decode.
        let now = before(self.horizon)?;
        match self.subject.local {
            Role::Candidate => {
                let until = now.checked_add(15 * SECOND).ok_or(Missing)?;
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

fn run(role: Role, horizon: Ns) -> Checked<()> {
    let view = Enrollment::read(horizon)?;
    let (bus, owner) = guest_manager::discover(horizon)?;
    let subject = Subject {
        view: &view,
        local: role,
        bus,
        owner: &owner,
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

#[test]
#[ignore = "requires sealed paired NSS guest, PID 1 and private virtio port"]
fn candidate() -> Checked<()> {
    let until = startup("/usr/libexec/arxcovo/candidate", Some(980))?;
    run(Role::Candidate, until)
}

#[test]
#[ignore = "requires sealed paired NSS guest and PID 1 dynamic identity"]
fn lookup() -> Checked<()> {
    let until = startup("/usr/libexec/arxcovo/gnu", None)?;
    run(Role::Service, until)
}

#[test]
#[ignore = "requires sealed paired NSS guest and both authenticated subjects"]
fn observer() -> Checked<()> {
    let until = startup("/usr/libexec/arxcovo/gnu", Some(981))?;
    let view = Enrollment::read(until)?;
    let (bus, owner) = guest_manager::discover(until)?;
    let pins = view.pins(bus, owner);
    let monitors = sync::Monitors::start(view.boot(), until)?;
    let last = witness::serve(&view, &pins, until)?;
    view.recheck(last.call.deadline_ns)?;
    monitors.complete(last)?;
    Ok(())
}

#[test]
fn ordinary_test_binary_refuses_before_guest_setup() {
    assert!(startup("/usr/libexec/arxcovo/candidate", Some(980)).is_err());
    assert!(startup("/usr/libexec/arxcovo/gnu", None).is_err());
    assert!(startup("/usr/libexec/arxcovo/gnu", Some(981)).is_err());
}
