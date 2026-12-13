//! Boot observations for the three fixed proof services. Never use a
//! peer-supplied name, PID, invocation, address or property as authority.
use super::super::Task;
use super::{
    Bus, Credentials, Id, Method, Missing, Ns, Observation, Pidfd, SERVICE, UNIT, require, wire,
};

pub fn discover(until: Ns) -> Observation<(Id, String)> {
    Bus::open(until)?.identity(until)
}

pub fn identify(original: &Pidfd, unit: &str, until: Ns) -> Observation<Id> {
    let profile = Profile::named(unit)?;
    identify_on(original, profile, Bus::open(until)?, until)
}

pub(super) fn identify_on(
    original: &Pidfd,
    profile: Profile,
    mut bus: Bus,
    until: Ns,
) -> Observation<Id> {
    let task = original.live(until)?;
    let main = profile.credentials(task)?;
    let (_, owner) = bus.identity(until)?;
    sample(original, profile, &mut bus, &owner, task, main, until)
}

// Repeat on this authenticated stream. Never reconnect to complete an
// observation, including when a property or the second handle lookup fails.
fn sample(
    original: &Pidfd,
    profile: Profile,
    bus: &mut Bus,
    owner: &str,
    task: Task,
    main: Credentials,
    until: Ns,
) -> Observation<Id> {
    let invocation = profile.invocation(bus, owner, original, until)?;
    for _ in 0..2 {
        profile.confirm(bus, owner, original, main, invocation, until)?;
        require(original.live(until)? == task)?;
    }
    bus.quiet(until)?;
    Ok(invocation)
}

/// One authenticated system bus connection reused across identities by a
/// single long-lived guest role. Only the SASL handshake, `Hello` and the
/// driver identity checks are shared. Every identity repeats the owner check,
/// the original pidfd lookup and both full property samples, and caches
/// nothing between calls. Any refusal discards the bus for good: later calls
/// fail without sending a byte, and nothing ever reconnects.
pub struct Session {
    bus: Option<Bus>,
    bus_id: Id,
    owner: String,
}

impl Session {
    pub fn open(until: Ns) -> Observation<Self> {
        Self::from_bus(Bus::open(until)?, None, until)
    }

    /// Require the bus and systemd owner already pinned for this boot.
    pub fn connect(expected_bus_id: Id, expected_owner: &str, until: Ns) -> Observation<Self> {
        Self::from_bus(
            Bus::open(until)?,
            Some((expected_bus_id, expected_owner)),
            until,
        )
    }

    pub(super) fn from_bus(
        mut bus: Bus,
        expected: Option<(Id, &str)>,
        until: Ns,
    ) -> Observation<Self> {
        let (bus_id, owner) = bus.identity(until)?;
        if let Some((id, name)) = expected {
            require(bus_id == id && owner == name)?;
        }
        Ok(Self {
            bus: Some(bus),
            bus_id,
            owner,
        })
    }

    pub fn identity(&self) -> (Id, &str) {
        (self.bus_id, &self.owner)
    }

    pub(super) fn closed(&self) -> bool {
        self.bus.is_none()
    }

    pub fn identify(&mut self, original: &Pidfd, unit: &str, until: Ns) -> Observation<Id> {
        // Take the bus first so that even a refused unit name ends the session.
        let bus = self.bus.take().ok_or(Missing)?;
        let profile = Profile::named(unit)?;
        self.identify_on(bus, original, profile, until)
    }

    pub(super) fn identify_profile(
        &mut self,
        original: &Pidfd,
        profile: Profile,
        until: Ns,
    ) -> Observation<Id> {
        let bus = self.bus.take().ok_or(Missing)?;
        self.identify_on(bus, original, profile, until)
    }

    // The bus is restored only after every check of this identity passed.
    fn identify_on(
        &mut self,
        mut bus: Bus,
        original: &Pidfd,
        profile: Profile,
        until: Ns,
    ) -> Observation<Id> {
        let task = original.live(until)?;
        let main = profile.credentials(task)?;
        bus.quiet(until)?;
        require(bus.owner(until)? == self.owner)?;
        let invocation = sample(original, profile, &mut bus, &self.owner, task, main, until)?;
        self.bus = Some(bus);
        Ok(invocation)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Profile {
    pub(super) id: &'static str,
    pub(super) object: &'static str,
    // ADR 0101 option 1: every proof service, including lookup, runs as its
    // own static, locked non-login identity. No DynamicUser allocation.
    pub(super) fixed: (u32, u32),
}

pub(super) const CANDIDATE: Profile = Profile {
    id: "arx-candidate.service",
    object: "/org/freedesktop/systemd1/unit/arx_2dcandidate_2eservice",
    fixed: (980, 980),
};
pub(super) const LOOKUP: Profile = Profile {
    id: "arx-lookup.service",
    object: "/org/freedesktop/systemd1/unit/arx_2dlookup_2eservice",
    fixed: (982, 982),
};
const OBSERVER: Profile = Profile {
    id: "arx-observer.service",
    object: "/org/freedesktop/systemd1/unit/arx_2dobserver_2eservice",
    fixed: (981, 981),
};

impl Profile {
    pub(super) fn named(unit: &str) -> Observation<Self> {
        [CANDIDATE, LOOKUP, OBSERVER]
            .into_iter()
            .find(|p| p.id == unit)
            .ok_or(Missing)
    }

    pub(super) fn credentials(self, task: Task) -> Observation<Credentials> {
        let main = Credentials {
            pid: task.pid,
            uid: task.uids[0],
            gid: task.gids[0],
        };
        require(main.valid() && task.matches(main, task.pidfs))?;
        require((main.uid, main.gid) == self.fixed)?;
        Ok(main)
    }

    pub(super) fn invocation(
        self,
        bus: &mut Bus,
        owner: &str,
        original: &Pidfd,
        until: Ns,
    ) -> Observation<Id> {
        let reply = bus.call(
            Method {
                destination: owner,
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
        wire::invocation(&reply, self.object, self.id)
    }

    // The caller just looked up this invocation with the original pidfd.
    // End every property sample with the same lookup and well-known owner.
    pub(super) fn confirm(
        self,
        bus: &mut Bus,
        owner: &str,
        original: &Pidfd,
        main: Credentials,
        invocation: Id,
        until: Ns,
    ) -> Observation<()> {
        self.state(bus, owner, main, invocation, until)?;
        require(self.invocation(bus, owner, original, until)? == invocation)?;
        require(bus.owner(until)? == owner)?;
        bus.quiet(until)
    }

    pub(super) fn state(
        self,
        bus: &mut Bus,
        owner: &str,
        main: Credentials,
        invocation: Id,
        until: Ns,
    ) -> Observation<()> {
        let mut get = |interface: &str, property: &str, expected: Vec<u8>| {
            let mut body = Vec::new();
            wire::string(&mut body, interface);
            wire::string(&mut body, property);
            let result = bus.call(
                Method {
                    destination: owner,
                    path: self.object,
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
            get(interface, key, wire::variant_string(value))?;
        }
        for (key, value) in [("MainPID", main.pid), ("UID", main.uid), ("GID", main.gid)] {
            get(SERVICE, key, wire::variant_u32(value))?;
        }
        get(UNIT, "Id", wire::variant_string(self.id))?;
        get(UNIT, "InvocationID", wire::variant_id(invocation))?;
        let fragment = format!("/etc/systemd/system/{}", self.id);
        get(UNIT, "FragmentPath", wire::variant_string(&fragment))?;
        get(
            UNIT,
            "DropInPaths",
            wire::variant_path(&format!("{fragment}.d/10-paired.conf")),
        )?;
        get(SERVICE, "NoNewPrivileges", wire::variant_bool(true))?;
        get(SERVICE, "Restart", wire::variant_string("no"))?;
        get(SERVICE, "NRestarts", wire::variant_u32(0))?;
        get(SERVICE, "DynamicUser", wire::variant_bool(false))?;
        if self.id == LOOKUP.id {
            get(SERVICE, "User", wire::variant_string("arx-lookup"))?;
        }
        Ok(())
    }
}
