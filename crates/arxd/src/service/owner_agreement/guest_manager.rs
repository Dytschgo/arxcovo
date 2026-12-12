//! Test-linked paired guest only. The bus identifies a live unit. It cannot
//! establish which files, overrides or executable were used at launch.
#![forbid(unsafe_code)]

use super::{
    Clock, Credentials, Digest, FileId, Id, Managed, Manager, Missing, Ns, Observation, Pins, Role,
    Unit,
    guest_custody::{Backing, Peer},
    native_transport::{Monotonic, Pidfd},
};
use bus::Bus;
use wire::{Method, require};

#[path = "guest_manager_bus.rs"]
mod bus;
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
    owner: String,
    bus_id: Id,
}

impl Enrollment {
    fn peer(local: Role, pins: &Pins<'_>, backing: Backing) -> Observation<Self> {
        let (role, unit, launch) = match local {
            Role::Candidate => (Role::Service, &pins.service, pins.view.service_launch),
            Role::Service => (Role::Candidate, &pins.candidate, pins.view.candidate_launch),
        };
        require(
            pins.valid()
                && backing.epoch == pins.view.epoch
                && backing.policy == pins.view.policy
                && backing.image != [0; 32]
                && wire::unique(&pins.owner)
                && unit.id.len() <= 255
                && !unit.id.contains('\0')
                && unit.object.len() <= 1024
                && !unit.object.contains('\0'),
        )?;
        Ok(Self {
            role,
            launch,
            backing,
            unit: unit.clone(),
            owner: pins.owner.clone(),
            bus_id: pins.bus_id,
        })
    }

    fn owner(&self, bus: &mut Bus, until: Ns) -> Observation<()> {
        let name = bus.driver("GetNameOwner", Some(SYSTEMD), "s", until)?;
        require(wire::single_string(&name)? == self.owner)
    }

    fn identify(&self, bus: &mut Bus, until: Ns) -> Observation<()> {
        let id = bus.driver("GetId", None, "s", until)?;
        require(
            wire::single_string(&id)? == hex::encode(self.bus_id)
                && bus.client_name() != self.owner,
        )?;
        self.owner(bus, until)?;
        // A unique name cannot transfer between connections on this bus.
        for (method, wanted) in [
            ("GetConnectionUnixProcessID", 1u32),
            ("GetConnectionUnixUser", 0),
        ] {
            require(bus.driver(method, Some(&self.owner), "u", until)? == wanted.to_le_bytes())?;
        }
        self.owner(bus, until)
    }

    fn unit(&self, bus: &mut Bus, original: &Pidfd, invocation: Id, until: Ns) -> Observation<()> {
        let reply = bus.call(
            Method {
                destination: &self.owner,
                path: "/org/freedesktop/systemd1",
                interface: "org.freedesktop.systemd1.Manager",
                member: "GetUnitByPIDFD",
                input: "h",
                output: "osay",
            },
            &0u32.to_le_bytes(),
            Some(original),
            until,
        )?;
        // object path, canonical ID, invocation byte array. No alias, null
        // invocation or numeric-PID fallback.
        let mut expected = Vec::new();
        wire::string(&mut expected, &self.unit.object);
        wire::string(&mut expected, &self.unit.id);
        expected.resize(expected.len().next_multiple_of(4), 0);
        expected.extend(16u32.to_le_bytes());
        expected.extend(invocation);
        require(reply == expected)
    }

    fn state(&self, bus: &mut Bus, main: Credentials, until: Ns) -> Observation<()> {
        let mut get = |interface: &str, property: &str, expected: Vec<u8>| {
            let mut body = Vec::new();
            wire::string(&mut body, interface);
            wire::string(&mut body, property);
            let result = bus.call(
                Method {
                    destination: &self.owner,
                    path: &self.unit.object,
                    interface: "org.freedesktop.DBus.Properties",
                    member: "Get",
                    input: "ss",
                    output: "v",
                },
                &body,
                None,
                until,
            )?;
            require(result == expected)
        };
        for (interface, key, value) in [
            (UNIT, "LoadState", "loaded"),
            (UNIT, "ActiveState", "active"),
            (UNIT, "SubState", "running"),
            (SERVICE, "Type", "exec"),
        ] {
            let mut expected = Vec::new();
            wire::signature(&mut expected, "s");
            wire::string(&mut expected, value);
            get(interface, key, expected)?;
        }
        for (key, value) in [("MainPID", main.pid), ("UID", main.uid), ("GID", main.gid)] {
            let mut expected = vec![1, b'u', 0, 0];
            expected.extend(value.to_le_bytes());
            get(SERVICE, key, expected)?;
        }
        Ok(())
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
        let fd = bus::connect(until)?;
        Self::start(expected, Bus::authenticate(fd, until)?, measurement, until)
    }

    fn start(expected: Enrollment, mut bus: Bus, measurement: M, until: Ns) -> Observation<Self> {
        expected.identify(&mut bus, until)?;
        bus.quiet(until)?;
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
        // Any loss of evidence terminates this instance. Never reauthenticate,
        // drain an ambiguous stream or accept a restarted main in this boot.
        let mut bus = self.bus.take().ok_or(Missing)?;
        let e = &self.expected;
        let task = original.live(until)?;
        let main = Credentials {
            pid: task.pid,
            uid: task.uids[0],
            gid: task.gids[0],
        };
        require(main.valid() && task.matches(main, task.pidfs))?;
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
        e.owner(&mut bus, until)?;
        e.unit(&mut bus, original, peer.invocation, until)?;
        e.state(&mut bus, main, until)?;
        e.unit(&mut bus, original, peer.invocation, until)?;
        e.owner(&mut bus, until)?;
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
#[path = "guest_manager_tests.rs"]
mod tests;
