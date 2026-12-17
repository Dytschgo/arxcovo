//! ADR 0101 D2-2 C3: the narrow `arxd.service` manager query behind (c) peer
//! authentication. **Unverified on real hardware.**
//!
//! Both roles of the M1 pair belong to the one `arxd.service` unit: the
//! supervisor in `DelegateSubgroup=supervisor`, the actor in its own process
//! leaf below the sibling actor subtree. Each side asks the protected system
//! manager, over the pinned private bus connection, which unit owns its
//! **original** peer pidfd and its own pidfd (`GetUnitByPIDFD`), and checks the
//! answers against the registered invocation and the live unit facts. Only
//! bus properties and the pinned on-disk unit bytes are read: there is no
//! cross-UID `/proc/<pid>` sample (the `ProductionManager::task` step is
//! deliberately absent) and no reload, reconnect or retry.
//!
//! The bus identity and the systemd owner (PID 1 as UID 0) are pinned at
//! connect. Each query brackets both original `GetUnitByPIDFD` answers with
//! liveness and an unchanged owner. Any bus error, owner change (a manager
//! re-exec), drift or indeterminate answer **latches** the query permanently:
//! a later call refuses without touching the bus, so a generation never
//! refreshes itself by reconnecting.
//!
//! Every call takes the caller's **absolute** cutoff, never a duration sampled
//! earlier: an expired cutoff refuses before any bus call, and every bus wait
//! is bounded by the cutoff itself.
#![forbid(unsafe_code)]

use super::{
    Clock, Id, Missing, Observation,
    bus_production::{Bus, Caller},
    enrollment_production::{Disk, HostDisk},
    manager_production::exec_start,
    native_transport::{Monotonic, Pidfd},
    production_wire::{self as wire, Method, require},
};
use crate::service::{owner_plan, owner_query};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::{os::fd::BorrowedFd, time::Instant};

const UNIT_IFACE: &str = "org.freedesktop.systemd1.Unit";
const SERVICE_IFACE: &str = "org.freedesktop.systemd1.Service";
const OBJECT: &str = "/org/freedesktop/systemd1/unit/arxd_2eservice";
const UNIT_ID: &str = "arxd.service";
const TEXT_BYTES: usize = 64 << 10;
const EXEC: &[&str] = &[
    "/usr/local/libexec/arxcovo/arxd",
    "service",
    "run",
    "--unit-abi=d2-2",
];
/// `Delegate=cpu cpuset memory pids`, in the manager's controller order.
const CONTROLLERS: &[&str] = &["cpu", "cpuset", "memory", "pids"];
/// `CAP_CHOWN | CAP_SETGID | CAP_SETUID | CAP_SETPCAP` (the standard-rights drop-in).
const BOUNDING_SET: u64 = 0x1c1;

/// Which local caller class asks: the root supervisor or the non-root actor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::service) enum QueryRole {
    Supervisor,
    Actor,
}

/// The registered facts the manager must confirm for the pair.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::service) struct ExpectedUnit {
    /// The registered manager invocation of `arxd.service` (never the launch ID).
    pub(in crate::service) invocation: Id,
    /// The supervisor's PID: only it may be the unit's `MainPID`.
    pub(in crate::service) main_pid: u32,
    /// The actor's PID, which must never be `MainPID`.
    pub(in crate::service) actor_pid: u32,
    /// The unit's own cgroup, from the querying side's pinned placement.
    pub(in crate::service) control_group: String,
    /// The registered unit definition digest.
    pub(in crate::service) revision: [u8; 32],
}

/// The manager refused, drifted or could not be asked; the query is latched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::service) struct UnitRefused;

impl From<Missing> for UnitRefused {
    fn from(_: Missing) -> Self {
        Self
    }
}

/// One pinned private bus connection used only for the pair's unit.
pub(in crate::service) struct ArxdUnitQuery {
    bus: Option<Bus>,
    bus_id: Id,
    owner: String,
}

/// The bus deadline of the absolute `cutoff` on the bus's monotonic clock. `Instant` is
/// the same monotonic clock and is sampled after it, so the deadline never falls later
/// than `cutoff`. An expired cutoff refuses here, before any bus call.
pub(super) fn until(cutoff: Instant) -> Observation<u64> {
    let now = Monotonic.now()?;
    let left = cutoff.saturating_duration_since(Instant::now());
    require(!left.is_zero())?;
    let nanos = u64::try_from(left.as_nanos()).map_err(|_| Missing)?;
    now.checked_add(nanos).ok_or(Missing)
}

fn live(pidfd: BorrowedFd<'_>) -> Observation<()> {
    let mut fds = [PollFd::from_borrowed_fd(pidfd, PollFlags::IN)];
    require(matches!(poll(&mut fds, Some(&Timespec::default())), Ok(0)))
}

fn variant_u64(value: u64) -> Vec<u8> {
    let mut out = vec![1, b't', 0, 0, 0, 0, 0, 0];
    out.extend(value.to_le_bytes());
    out
}

fn variant_strings(values: &[&str]) -> Vec<u8> {
    let mut payload = Vec::new();
    for value in values {
        wire::string(&mut payload, value);
    }
    let mut out = Vec::new();
    wire::signature(&mut out, "as");
    out.extend(
        u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend(payload);
    out
}

impl ArxdUnitQuery {
    /// Opens the private system bus connection for `role` and pins its bus ID and the
    /// systemd owner (PID 1 as UID 0).
    ///
    /// # Errors
    ///
    /// The caller class, socket, authentication or owner did not qualify before the
    /// absolute `cutoff`.
    pub(in crate::service) fn connect(
        role: QueryRole,
        cutoff: Instant,
    ) -> Result<Self, UnitRefused> {
        let until = until(cutoff)?;
        let caller = match role {
            QueryRole::Supervisor => Caller::Root,
            QueryRole::Actor => Caller::Service,
        };
        let mut bus = Bus::open(caller, until)?;
        let (bus_id, owner) = bus.identity(until)?;
        Ok(Self {
            bus: Some(bus),
            bus_id,
            owner,
        })
    }

    /// Whether an earlier failure latched this query.
    pub(in crate::service) fn latched(&self) -> bool {
        self.bus.is_none()
    }

    /// Confirms that the original `peer` and `own` pidfds both belong to the registered
    /// `arxd.service` invocation, that only the supervisor is `MainPID`, and that the live
    /// unit is the pinned delegated, sandboxed, bounded definition with no pending reload.
    /// No bus call starts at or after the absolute `cutoff`, and every bus wait ends by it.
    ///
    /// # Errors
    ///
    /// Any mismatch, bus failure or expired cutoff; the query is then permanently latched.
    pub(in crate::service) fn verify(
        &mut self,
        peer: BorrowedFd<'_>,
        own: BorrowedFd<'_>,
        expected: &ExpectedUnit,
        cutoff: Instant,
    ) -> Result<(), UnitRefused> {
        let result = self.sample(peer, own, expected, cutoff);
        if result.is_err() {
            // Disconnect: no later call may reach the bus or report validity.
            self.bus = None;
        }
        result.map_err(UnitRefused::from)
    }

    fn sample(
        &mut self,
        peer: BorrowedFd<'_>,
        own: BorrowedFd<'_>,
        expected: &ExpectedUnit,
        cutoff: Instant,
    ) -> Observation<()> {
        require(
            expected.invocation != [0; 16]
                && expected.main_pid > 1
                && expected.actor_pid > 1
                && expected.main_pid != expected.actor_pid
                && expected.control_group.starts_with('/'),
        )?;
        // The bus deadline is the caller's absolute cutoff, converted here, immediately
        // before the first bus use: no earlier sample is carried forward.
        let until = until(cutoff)?;
        let (peer_handle, own_handle) = (Pidfd::duplicate(peer)?, Pidfd::duplicate(own)?);
        live(peer)?;
        live(own)?;
        let (owner, bus_id) = (self.owner.clone(), self.bus_id);
        let bus = self.bus.as_mut().ok_or(Missing)?;
        bus.quiet(until)?;
        // The pinned bus ID and its PID 1, UID 0 manager owner, re-proven on every query.
        require(bus.identity(until)? == (bus_id, owner.clone()))?;
        let first = (
            unit_of(bus, &owner, &peer_handle, until)?,
            unit_of(bus, &owner, &own_handle, until)?,
        );
        require(first == (expected.invocation, expected.invocation))?;
        state(bus, &owner, expected, until)?;
        definition(expected)?;
        let second = (
            unit_of(bus, &owner, &peer_handle, until)?,
            unit_of(bus, &owner, &own_handle, until)?,
        );
        require(second == first)?;
        require(bus.owner(until)? == owner)?;
        bus.quiet(until)?;
        live(peer)?;
        live(own)
    }
}

/// `GetUnitByPIDFD` for one original handle: the invocation of exactly `arxd.service`.
fn unit_of(bus: &mut Bus, owner: &str, pidfd: &Pidfd, until: u64) -> Observation<Id> {
    let reply = bus.call_or_reject(
        &Method {
            destination: owner,
            path: "/org/freedesktop/systemd1",
            interface: "org.freedesktop.systemd1.Manager",
            member: "GetUnitByPIDFD",
            input: "h",
            output: "osay",
        },
        &0u32.to_le_bytes(),
        Some(pidfd),
        until,
    )?;
    wire::invocation(&reply.ok_or(Missing)?, OBJECT, UNIT_ID)
}

fn state(bus: &mut Bus, owner: &str, e: &ExpectedUnit, until: u64) -> Observation<()> {
    let mut get = |interface: &str, name: &str| -> Observation<Vec<u8>> {
        let mut body = Vec::new();
        wire::string(&mut body, interface);
        wire::string(&mut body, name);
        bus.call(
            &Method {
                destination: owner,
                path: OBJECT,
                interface: "org.freedesktop.DBus.Properties",
                member: "Get",
                input: "ss",
                output: "v",
            },
            &body,
            None,
            until,
        )
    };
    let checks: [(&str, &str, Vec<u8>); 19] = [
        (UNIT_IFACE, "LoadState", wire::variant_string("loaded")),
        (UNIT_IFACE, "ActiveState", wire::variant_string("active")),
        (UNIT_IFACE, "SubState", wire::variant_string("running")),
        (UNIT_IFACE, "Id", wire::variant_string(UNIT_ID)),
        (UNIT_IFACE, "InvocationID", wire::variant_id(e.invocation)),
        (
            UNIT_IFACE,
            "FragmentPath",
            wire::variant_string(owner_query::UNIT_PATH),
        ),
        (
            UNIT_IFACE,
            "DropInPaths",
            wire::variant_path(owner_query::DROPIN_PATH),
        ),
        (UNIT_IFACE, "NeedDaemonReload", wire::variant_bool(false)),
        (SERVICE_IFACE, "Type", wire::variant_string("notify")),
        (SERVICE_IFACE, "MainPID", wire::variant_u32(e.main_pid)),
        (
            SERVICE_IFACE,
            "ControlGroup",
            wire::variant_string(&e.control_group),
        ),
        (SERVICE_IFACE, "Delegate", wire::variant_bool(true)),
        (
            SERVICE_IFACE,
            "DelegateControllers",
            variant_strings(CONTROLLERS),
        ),
        (
            SERVICE_IFACE,
            "DelegateSubgroup",
            wire::variant_string("supervisor"),
        ),
        (SERVICE_IFACE, "NoNewPrivileges", wire::variant_bool(true)),
        (SERVICE_IFACE, "ProtectSystem", wire::variant_string("full")),
        (SERVICE_IFACE, "ProtectHome", wire::variant_string("yes")),
        (SERVICE_IFACE, "PrivateTmp", wire::variant_bool(true)),
        (
            SERVICE_IFACE,
            "CapabilityBoundingSet",
            variant_u64(BOUNDING_SET),
        ),
    ];
    for (interface, name, value) in checks {
        require(get(interface, name)? == value)?;
    }
    // The actor is never the main process, whatever answered above.
    require(e.actor_pid != e.main_pid)?;
    let exec = exec_start(&get(SERVICE_IFACE, "ExecStart")?)?;
    require(matches!(exec.as_slice(), [one]
        if !one.ignore
            && Some(one.path.as_str()) == EXEC.first().copied()
            && one.argv.iter().map(String::as_str).eq(EXEC.iter().copied())))
}

/// The loaded definition is the pinned on-disk bytes and the registered revision.
fn definition(e: &ExpectedUnit) -> Observation<()> {
    let mut disk = HostDisk;
    let unit = disk.read(owner_query::UNIT_PATH, TEXT_BYTES)?.0;
    let dropin = disk.read(owner_query::DROPIN_PATH, TEXT_BYTES)?.0;
    require(unit == owner_plan::UNIT && dropin == owner_plan::DROPIN)?;
    let revision = arxcovo_b1::protocol::unit_definition(
        UNIT_ID,
        &unit,
        &[(owner_query::DROPIN_PATH, &dropin)],
    );
    require(revision == e.revision)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::linux_test_installed::peer::registered::manager_confirm;
    use rustix::{
        net::{AddressFamily, SocketFlags, SocketType, socketpair},
        process::{PidfdFlags, getpid, pidfd_open},
    };
    use std::{
        os::fd::{AsFd as _, OwnedFd},
        time::Duration,
    };

    #[test]
    fn fixed_variants_are_exact() {
        assert_eq!(variant_u64(BOUNDING_SET)[..8], [1, b't', 0, 0, 0, 0, 0, 0]);
        let strings = variant_strings(CONTROLLERS);
        assert_eq!(&strings[..4], &[2, b'a', b's', 0]);
        assert_eq!(
            u32::from_le_bytes(strings[4..8].try_into().unwrap()) as usize,
            strings.len() - 8
        );
        assert_eq!(BOUNDING_SET, (1 << 0) | (1 << 6) | (1 << 7) | (1 << 8));
    }

    #[test]
    fn malformed_expectations_refuse_before_the_bus() {
        let mut query = ArxdUnitQuery {
            bus: None,
            bus_id: [1; 16],
            owner: ":1.1".into(),
        };
        let own = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        );
        let Ok(own) = own else { return };
        use std::os::fd::AsFd;
        let expected = ExpectedUnit {
            invocation: [3; 16],
            main_pid: 10,
            actor_pid: 10,
            control_group: "/system.slice/arxd.service".into(),
            revision: [4; 32],
        };
        assert_eq!(
            query.verify(
                own.as_fd(),
                own.as_fd(),
                &expected,
                Instant::now() + Duration::from_secs(1)
            ),
            Err(UnitRefused)
        );
        assert!(query.latched());
    }

    fn expected() -> ExpectedUnit {
        ExpectedUnit {
            invocation: [3; 16],
            main_pid: 10,
            actor_pid: 11,
            control_group: "/system.slice/arxd.service".into(),
            revision: [4; 32],
        }
    }

    /// A query over one end of a connected socket pair; the other end sees every bus byte.
    fn over_pair() -> (ArxdUnitQuery, OwnedFd) {
        let (ours, theirs) = socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        let query = ArxdUnitQuery {
            bus: Some(Bus::over_test_socket(ours)),
            bus_id: [1; 16],
            owner: ":1.1".into(),
        };
        (query, theirs)
    }

    /// Every byte the query wrote before it was dropped (its end closed).
    fn written(query: ArxdUnitQuery, theirs: &OwnedFd) -> usize {
        drop(query);
        let mut total = 0;
        let mut buf = [0; 512];
        while let Ok(n @ 1..) = rustix::io::read(theirs, &mut buf) {
            total += n;
        }
        total
    }

    /// Fix 3/3 R1 #4: a delayed side census that spends the whole remaining manager budget
    /// refuses before the manager query, and the query itself, handed that spent absolute
    /// cutoff, refuses before the bus: no bus call starts after expiry. The control proves
    /// the probe: a live cutoff does reach the bus, and its wait ends by the cutoff.
    #[test]
    fn a_spent_manager_cutoff_starts_no_bus_call() {
        let own = pidfd_open(getpid(), PidfdFlags::empty());
        let Ok(own) = own else { return };
        let (mut query, theirs) = over_pair();
        let until = Instant::now() + Duration::from_millis(50);
        let queries = std::cell::Cell::new(0);
        let refused = manager_confirm(
            until,
            || {
                // The delayed side census: it returns only once the budget is spent.
                while Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok(own.as_fd())
            },
            |child, cutoff| {
                queries.set(queries.get() + 1);
                query
                    .verify(child, own.as_fd(), &expected(), cutoff)
                    .map_err(|_| anyhow::anyhow!("manager refused"))
            },
        );
        assert!(refused.is_err());
        assert_eq!(queries.get(), 0, "the manager query never started");
        assert!(!query.latched());
        // The query itself refuses a spent cutoff before any bus call, and latches.
        assert_eq!(
            query.verify(own.as_fd(), own.as_fd(), &expected(), until),
            Err(UnitRefused)
        );
        assert!(query.latched());
        assert_eq!(written(query, &theirs), 0, "no bus byte after expiry");

        // Control: a live cutoff reaches the bus (the silent peer never answers), and the
        // refused wait ends by that absolute cutoff.
        let (mut query, theirs) = over_pair();
        let cutoff = Instant::now() + Duration::from_millis(200);
        assert_eq!(
            query.verify(own.as_fd(), own.as_fd(), &expected(), cutoff),
            Err(UnitRefused)
        );
        let late = Instant::now().saturating_duration_since(cutoff);
        assert!(
            late < Duration::from_millis(500),
            "waited {late:?} past the cutoff"
        );
        assert!(
            written(query, &theirs) > 0,
            "the live query reached the bus"
        );
    }
}
