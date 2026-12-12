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
    let invocation = profile.invocation(&mut bus, &owner, original, until)?;
    // Repeat on this authenticated stream. Never reconnect to complete an
    // observation, including when a property or the second handle lookup fails.
    for _ in 0..2 {
        profile.confirm(&mut bus, &owner, original, main, invocation, until)?;
        require(original.live(until)? == task)?;
    }
    bus.quiet(until)?;
    Ok(invocation)
}

#[derive(Clone, Copy)]
pub(super) struct Profile {
    pub(super) id: &'static str,
    pub(super) object: &'static str,
    // The lookup service has its own DynamicUser allocation on each boot.
    pub(super) fixed: Option<(u32, u32)>,
}

pub(super) const CANDIDATE: Profile = Profile {
    id: "arx-candidate.service",
    object: "/org/freedesktop/systemd1/unit/arx_2dcandidate_2eservice",
    fixed: Some((980, 980)),
};
pub(super) const LOOKUP: Profile = Profile {
    id: "arx-lookup.service",
    object: "/org/freedesktop/systemd1/unit/arx_2dlookup_2eservice",
    fixed: None,
};
const OBSERVER: Profile = Profile {
    id: "arx-observer.service",
    object: "/org/freedesktop/systemd1/unit/arx_2dobserver_2eservice",
    fixed: Some((981, 981)),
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
        require(match self.fixed {
            Some(ids) => (main.uid, main.gid) == ids,
            None => main.uid == main.gid && (61184..=65519).contains(&main.uid),
        })?;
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
        get(
            SERVICE,
            "DynamicUser",
            wire::variant_bool(self.fixed.is_none()),
        )?;
        if self.fixed.is_none() {
            get(SERVICE, "User", wire::variant_string("arx-lookup"))?;
        }
        Ok(())
    }
}
