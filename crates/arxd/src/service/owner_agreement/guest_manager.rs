//! Test-linked paired guest only. The bus identifies a live unit. It cannot
//! establish which files, overrides or executable were used at launch.
#![forbid(unsafe_code)]

use super::{
    Clock, Credentials, Digest, FileId, Id, Managed, Manager, Missing, Ns, Observation, Pins, Role,
    Unit,
    guest_custody::{Backing, Peer, Stage},
    native_transport::{Monotonic, Pidfd},
};
use bus::Bus;
pub use enroll::{Session, discover, identify};
use wire::{Method, require};

#[path = "guest_manager_bus.rs"]
mod bus;
#[path = "guest_manager_enroll.rs"]
mod enroll;
#[path = "guest_manager_trace.rs"]
pub(super) mod trace;
#[path = "guest_manager_wire.rs"]
mod wire;

const SYSTEMD: &str = "org.freedesktop.systemd1";
const UNIT: &str = "org.freedesktop.systemd1.Unit";
const SERVICE: &str = "org.freedesktop.systemd1.Service";

/// Independent observation from the guest harness under its external watch.
/// Bind the immutable backing, effective definition (including all drop-ins
/// and environment), direct launch and continuous exec exclusion to this
/// exact pidfs task and invocation. Require the same boot, namespaces and
/// protected system bus configuration. No copied pins or bus-derived digest.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Launch {
    pub backing: Backing,
    pub peer: Peer,
    pub definition: Digest,
}

pub trait Measurement {
    fn measure(&mut self, original: &Pidfd, until: Ns) -> Observation<Launch>;
}

struct Enrollment {
    role: Role,
    launch: Digest,
    backing: Backing,
    unit: Unit,
    profile: enroll::Profile,
    owner: String,
    bus_id: Id,
}

impl Enrollment {
    fn peer(local: Role, pins: &Pins<'_>, backing: Backing) -> Observation<Self> {
        let (role, unit, launch, profile) = match local {
            Role::Candidate => (
                Role::Service,
                &pins.service,
                pins.view.service_launch,
                enroll::LOOKUP,
            ),
            Role::Service => (
                Role::Candidate,
                &pins.candidate,
                pins.view.candidate_launch,
                enroll::CANDIDATE,
            ),
        };
        require(
            pins.valid()
                && backing.epoch == pins.view.epoch
                && backing.policy == pins.view.policy
                && backing.image != [0; 32]
                && wire::unique(&pins.owner)
                && pins.candidate.id == enroll::CANDIDATE.id
                && pins.candidate.object == enroll::CANDIDATE.object
                && pins.service.id == enroll::LOOKUP.id
                && pins.service.object == enroll::LOOKUP.object,
        )?;
        Ok(Self {
            role,
            launch,
            backing,
            unit: unit.clone(),
            profile,
            owner: pins.owner.clone(),
            bus_id: pins.bus_id,
        })
    }
}

pub struct GuestManager<M> {
    expected: Enrollment,
    bus: Option<Bus>,
    measurement: M,
    first: Option<(Peer, Credentials)>,
}

impl<M: Measurement> GuestManager<M> {
    /// One connection per role for the entire boot, under the startup watch.
    pub fn connect(
        local: Role,
        pins: &Pins<'_>,
        backing: Backing,
        measurement: M,
        until: Ns,
    ) -> Observation<Self> {
        let expected = Enrollment::peer(local, pins, backing)?;
        Self::start(expected, Bus::open(until)?, measurement, until)
    }

    fn start(expected: Enrollment, mut bus: Bus, measurement: M, until: Ns) -> Observation<Self> {
        let (id, owner) = bus.identity(until)?;
        require(id == expected.bus_id && owner == expected.owner)?;
        Ok(Self {
            expected,
            bus: Some(bus),
            measurement,
            first: None,
        })
    }
}

impl<M: Measurement> Manager<Pidfd> for GuestManager<M> {
    fn observe(&mut self, original: &Pidfd, until: Ns) -> Observation<Managed> {
        Stage::Peer.check(self.observe_peer(original, until))
    }
}

impl<M: Measurement> GuestManager<M> {
    fn observe_peer(&mut self, original: &Pidfd, until: Ns) -> Observation<Managed> {
        // Any loss of evidence terminates this instance. Never reauthenticate,
        // drain an ambiguous stream or accept a restarted main in this boot.
        let mut bus = self.bus.take().ok_or(Missing)?;
        let e = &self.expected;
        let task = original.live(until)?;
        let main = e.profile.credentials(task)?;
        bus.quiet(until)?;
        let measured = self.measurement.measure(original, until)?;
        let peer = measured.peer;
        require(
            measured.backing == e.backing
                && measured.definition == e.unit.definition
                && peer.role == e.role
                && peer.launch == e.launch
                && peer.epoch == e.backing.epoch
                && peer.policy == e.backing.policy
                && peer.pidfs == task.pidfs
                && peer.invocation != [0; 16]
                && self.first.is_none_or(|old| old == (peer, main)),
        )?;
        require(bus.owner(until)? == e.owner)?;
        require(e.profile.invocation(&mut bus, &e.owner, original, until)? == peer.invocation)?;
        e.profile
            .confirm(&mut bus, &e.owner, original, main, peer.invocation, until)?;
        require(
            original.live(until)? == task && self.measurement.measure(original, until)? == measured,
        )?;
        require(original.live(until)? == task)?;
        bus.quiet(until)?;
        self.bus = Some(bus);
        self.first = Some((peer, main));
        Ok(Managed {
            epoch: measured.backing.epoch,
            bus_id: e.bus_id,
            owner: e.owner.clone(),
            unit: Unit {
                definition: measured.definition,
                ..e.unit.clone()
            },
            invocation: peer.invocation,
            active: true,
            running: true,
            main,
        })
    }
}

#[cfg(test)]
#[path = "guest_manager_hello_replay_tests.rs"]
mod hello_replay_tests;
#[cfg(test)]
#[path = "guest_manager_tests.rs"]
mod tests;
