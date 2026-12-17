//! ADR 0101 D2-2 production manager observation. Live at `d2-2`.
//!
//! Each role observes the other's unit over the system bus: `arx-lookup`
//! observes `arxd.service` (the root candidate) and `arxd` observes
//! `arx-lookup.service` (the static non-root service). Only fixed unit
//! facts, the pinned on-disk unit bytes and live kernel task credentials are
//! authority. The bus identifies a live unit; it cannot establish which
//! executable was used at launch (see `enrollment_production`).
//!
//! Exec continuity of the lookup (owner 2026-12-14, Option 1A): the lookup
//! seals itself with a no-exec seccomp filter before it binds or signals
//! readiness, so it can never become another image. Every sample requires
//! its main task's own `/proc/<pid>/status` to show `NoNewPrivs: 1` and
//! filter-mode `Seccomp: 2`, the live unit to report `Restart=no`,
//! `NRestarts=0` and `MemoryDenyWriteExecute=yes`, and the release manifest
//! and on-disk image to match the enrolled pins.
#![forbid(unsafe_code)]

use super::bus_production::{Bus, Caller};
use super::enrollment_production::{Disk, definition};
use super::native_transport::Pidfd;
use super::production_wire::{self as wire, Method, require};
use super::{Credentials, Digest, Epoch, FileId, Id, Managed, Manager, Missing, Ns, Observation};
use super::{Role, Task, Unit};
use crate::service::owner_artifacts;
#[cfg(test)]
use crate::service::{owner_plan, owner_query};
use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};

const UNIT_IFACE: &str = "org.freedesktop.systemd1.Unit";
const SERVICE_IFACE: &str = "org.freedesktop.systemd1.Service";
const TEXT_BYTES: usize = 64 << 10;

/// The pinned D2-2 `arx-lookup.service`, written out independently of the
/// packaged file. The installer ships `packaging/linux/arx-lookup.service`
/// (`service::owner_plan::LOOKUP_UNIT`); a test requires the two byte for byte.
pub(super) const LOOKUP_UNIT: &[u8] = concat!(
    "# ADR 0101 account lookup service (D2-2). The binary seals itself against\n",
    "# exec, verifies the release and enrolls before it binds or signals\n",
    "# readiness. Static identity only (lookup identity option 1).\n",
    "[Unit]\n",
    "Description=Arxcovo account lookup service\n",
    "After=dbus.service\n",
    "\n",
    "[Service]\n",
    "Type=notify\n",
    "NotifyAccess=main\n",
    "User=arx-lookup\n",
    "Group=arx-lookup\n",
    "ExecStart=/usr/local/libexec/arxcovo/arx-lookup\n",
    "Restart=no\n",
    "TimeoutStopSec=5s\n",
    "# Limited-root arxd holds no DAC override, so the socket node must admit its\n",
    "# connect. The exchange authenticates every peer from kernel credentials.\n",
    "RuntimeDirectory=arxcovo-lookup\n",
    "RuntimeDirectoryMode=0755\n",
    "UMask=0000\n",
    "StandardInput=null\n",
    "NoNewPrivileges=yes\n",
    "MemoryDenyWriteExecute=yes\n",
    "CapabilityBoundingSet=\n",
    "AmbientCapabilities=\n",
    "RestrictNamespaces=yes\n",
    "RestrictSUIDSGID=yes\n",
    "ProtectSystem=strict\n",
    "ProtectHome=read-only\n",
    "PrivateTmp=yes\n",
    "RemoveIPC=yes\n",
    "LimitCORE=0\n",
)
.as_bytes();
/// The installed sysusers policy, shipped with the lookup unit.
pub(super) const LOOKUP_SYSUSERS: &[u8] = owner_artifacts::LOOKUP_SYSUSERS;
const LOOKUP_FRAGMENT: &str = owner_artifacts::LOOKUP_UNIT_PATH;
const LOOKUP_EXEC: &[&str] = &["/usr/local/libexec/arxcovo/arx-lookup"];
const ARXD_EXEC: &[&str] = &[
    "/usr/local/libexec/arxcovo/arxd",
    "service",
    "run",
    "--unit-abi=d2-2",
];
const ARXD_DROP_INS: &[(&str, &[u8])] = &[(owner_artifacts::DROPIN_PATH, owner_artifacts::DROPIN)];
/// The static `arx-lookup` login and group name.
pub(super) const LOOKUP_USER: &str = "arx-lookup";

/// `arxd` resolves the owner while loading its configuration, before it
/// sends `READY=1`, so its unit is still `activating/start` at that point.
const CANDIDATE_STATES: &[(&str, &str)] = &[("active", "running"), ("activating", "start")];
const SERVICE_STATES: &[(&str, &str)] = &[("active", "running")];

/// Fixed facts of one observed unit, per role. No `Profile.fixed` UIDs.
#[derive(Clone, Copy)]
pub(super) struct UnitFacts<'a> {
    pub(super) id: &'a str,
    pub(super) object: &'a str,
    pub(super) fragment: &'a str,
    pub(super) unit: &'a [u8],
    pub(super) drop_ins: &'a [(&'a str, &'a [u8])],
    pub(super) exec_start: &'a [&'a str],
    pub(super) states: &'a [(&'a str, &'a str)],
    pub(super) service_type: &'a str,
    /// `User=`/`Group=`, empty for the root candidate.
    pub(super) user: &'a str,
    /// All five capability sets of the main task and both unit sets empty.
    pub(super) no_capabilities: bool,
    /// The disposable lookup: live `Restart=no` and `NRestarts=0`, so a
    /// stopped lookup is never silently replaced by a new invocation.
    pub(super) never_restarts: bool,
    /// The sealed lookup: `MemoryDenyWriteExecute=yes` on the unit and a
    /// filter-mode seccomp (`Seccomp: 2`) on the live main task.
    pub(super) sealed: bool,
}

impl UnitFacts<'_> {
    pub(super) fn definition(&self) -> Digest {
        definition(self.id, self.unit, self.drop_ins)
    }
}

/// `arxd.service` as `arx-lookup` observes it.
pub(super) const CANDIDATE: UnitFacts<'static> = UnitFacts {
    id: "arxd.service",
    object: "/org/freedesktop/systemd1/unit/arxd_2eservice",
    fragment: owner_artifacts::UNIT_PATH,
    unit: owner_artifacts::UNIT,
    drop_ins: ARXD_DROP_INS,
    exec_start: ARXD_EXEC,
    states: CANDIDATE_STATES,
    service_type: "notify",
    user: "",
    no_capabilities: false,
    never_restarts: false,
    sealed: false,
};

/// `arx-lookup.service` as `arxd` observes it.
pub(super) const SERVICE: UnitFacts<'static> = UnitFacts {
    id: "arx-lookup.service",
    object: "/org/freedesktop/systemd1/unit/arx_2dlookup_2eservice",
    fragment: LOOKUP_FRAGMENT,
    unit: LOOKUP_UNIT,
    drop_ins: &[],
    exec_start: LOOKUP_EXEC,
    states: SERVICE_STATES,
    service_type: "notify",
    user: LOOKUP_USER,
    no_capabilities: true,
    never_restarts: true,
    sealed: true,
};

/// The kernel identity class of the observed main task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Identity {
    /// Static `arxd`: all four UIDs and GIDs are 0.
    Root,
    /// The static `arx-lookup` record from held `/etc/passwd`.
    Static { uid: u32, gid: u32 },
}

impl Identity {
    pub(super) fn credentials(self, task: Task) -> Observation<Credentials> {
        let (uid, gid) = match self {
            Self::Root => (0, 0),
            Self::Static { uid, gid } => {
                require((1..=999).contains(&uid) && uid == gid)?;
                (uid, gid)
            }
        };
        let main = Credentials {
            pid: task.pid,
            uid,
            gid,
        };
        require((2..=i32::MAX.cast_unsigned()).contains(&task.pid))?;
        require(task.matches(main, task.pidfs))?;
        Ok(main)
    }
}

fn record(line: &str, fields: usize) -> Option<Vec<&str>> {
    let parts: Vec<&str> = line.split(':').collect();
    (parts.len() == fields).then_some(parts)
}

fn number(text: &str) -> Observation<u32> {
    require(!text.is_empty() && text.len() <= 10 && text.bytes().all(|b| b.is_ascii_digit()))?;
    text.parse().map_err(|_| Missing)
}

/// The static `arx-lookup` identity from the held account bytes: exactly one
/// locked system record (`1..=999`, `uid == gid`, `nologin`), no alias of
/// its UID or GID, its same-named group without members, and no other
/// account whose primary group it is. The passwd password field must be the
/// shadow marker `x` or a lock (`*`, or any `!` prefix), never empty; the
/// installed lock itself is [`lookup_locked`] evidence.
pub(super) fn lookup_identity(passwd: &[u8], group: &[u8]) -> Observation<Identity> {
    let passwd = std::str::from_utf8(passwd).map_err(|_| Missing)?;
    let group = std::str::from_utf8(group).map_err(|_| Missing)?;
    let named = |text: &str, fields| -> Observation<Vec<Vec<String>>> {
        let mut rows = Vec::new();
        for line in text.lines().filter(|l| !l.is_empty()) {
            let row = record(line, fields).ok_or(Missing)?;
            rows.push(row.into_iter().map(str::to_owned).collect());
        }
        Ok(rows)
    };
    let users = named(passwd, 7)?;
    let groups = named(group, 4)?;
    let mut matching = users.iter().filter(|r| r[0] == LOOKUP_USER);
    let user = matching.next().ok_or(Missing)?;
    require(matching.next().is_none())?;
    let (uid, gid) = (number(&user[2])?, number(&user[3])?);
    require(
        (1..=999).contains(&uid)
            && uid == gid
            && (user[1] == "x" || locked(&user[1]))
            && user[6] == "/usr/sbin/nologin"
            && users
                .iter()
                .filter(|r| number(&r[2]).ok() == Some(uid))
                .count()
                == 1
            && users
                .iter()
                .filter(|r| number(&r[3]).ok() == Some(gid))
                .count()
                == 1,
    )?;
    let mut matching = groups.iter().filter(|r| r[0] == LOOKUP_USER);
    let entry = matching.next().ok_or(Missing)?;
    require(
        matching.next().is_none()
            && number(&entry[2])? == gid
            && entry[3].is_empty()
            && groups
                .iter()
                .filter(|r| number(&r[2]).ok() == Some(gid))
                .count()
                == 1,
    )?;
    Ok(Identity::Static { uid, gid })
}

/// A password field that admits no password: `*`, or any `!` prefix
/// (`!`, `!*`, `!!`, or a locked hash). Never empty.
fn locked(field: &str) -> bool {
    field == "*" || field.starts_with('!')
}

/// The installed lock of the static lookup account, from `/etc/shadow` as
/// root `arxd` reads it: exactly one well-formed `arx-lookup` record whose
/// password field is locked. A sysusers template alone cannot prove it.
pub(super) fn lookup_locked(shadow: &[u8]) -> Observation<()> {
    let shadow = std::str::from_utf8(shadow).map_err(|_| Missing)?;
    let mut matching = Vec::new();
    for line in shadow.lines().filter(|l| !l.is_empty()) {
        let row = record(line, 9).ok_or(Missing)?;
        if row[0] == LOOKUP_USER {
            matching.push(row);
        }
    }
    require(matches!(matching.as_slice(), [one] if locked(one[1])))
}

/// Live main-task facts from one bounded `/proc/<pid>/status` read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Status {
    pub(super) pid: u32,
    /// Real, effective, saved and filesystem IDs.
    pub(super) uids: [u32; 4],
    pub(super) gids: [u32; 4],
    pub(super) nnp: bool,
    /// `Seccomp:` mode (0 off, 1 strict, 2 filter), if the kernel reports it.
    pub(super) seccomp: Option<u8>,
    /// Inheritable, permitted, effective, bounding and ambient.
    pub(super) caps: [u64; 5],
}

fn ids(value: &str) -> Observation<[u32; 4]> {
    let fields: Vec<&str> = value.split('\t').collect();
    require(fields.len() == 4)?;
    let mut out = [0; 4];
    for (slot, field) in out.iter_mut().zip(fields) {
        *slot = number(field)?;
    }
    Ok(out)
}

/// Each needed key exactly once: `Pid`, `Uid`, `Gid`, `NoNewPrivs`, the five
/// capability sets, and `Seccomp` at most once.
pub(super) fn status_facts(bytes: &[u8]) -> Observation<Status> {
    const KEYS: [&str; 5] = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"];
    let text = std::str::from_utf8(bytes).map_err(|_| Missing)?;
    let (mut pid, mut uids, mut gids, mut nnp, mut seccomp) = (None, None, None, None, None);
    let mut caps = [None; 5];
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim_start_matches('\t');
        match key {
            "Pid" => {
                require(pid.is_none())?;
                pid = Some(number(value)?);
            }
            "Uid" => {
                require(uids.is_none())?;
                uids = Some(ids(value)?);
            }
            "Gid" => {
                require(gids.is_none())?;
                gids = Some(ids(value)?);
            }
            "NoNewPrivs" => {
                require(nnp.is_none())?;
                nnp = Some(match value {
                    "0" => false,
                    "1" => true,
                    _ => return Err(Missing),
                });
            }
            "Seccomp" => {
                require(seccomp.is_none())?;
                seccomp = Some(match value {
                    "0" => 0,
                    "1" => 1,
                    "2" => 2,
                    _ => return Err(Missing),
                });
            }
            _ => {
                if let Some(index) = KEYS.iter().position(|k| *k == key) {
                    require(caps[index].is_none() && value.len() == 16)?;
                    caps[index] = Some(u64::from_str_radix(value, 16).map_err(|_| Missing)?);
                }
            }
        }
    }
    let mut sets = [0; 5];
    for (set, cap) in sets.iter_mut().zip(caps) {
        *set = cap.ok_or(Missing)?;
    }
    Ok(Status {
        pid: pid.ok_or(Missing)?,
        uids: uids.ok_or(Missing)?,
        gids: gids.ok_or(Missing)?,
        nnp: nnp.ok_or(Missing)?,
        seccomp,
        caps: sets,
    })
}

/// The sealed lookup's own live facts: NNP and filter-mode seccomp. Shared by
/// `arxd`'s every-sample check and the lookup's own post-seal self-check.
pub(super) fn sealed(status: &Status) -> bool {
    status.nnp && status.seccomp == Some(2)
}

/// One parsed `ExecStart` record: path, argv and the ignore-failure flag.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Exec {
    pub(super) path: String,
    pub(super) argv: Vec<String>,
    pub(super) ignore: bool,
}

struct Cursor<'a> {
    body: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn align(&mut self, to: usize) -> Observation<()> {
        let next = self.at.next_multiple_of(to);
        require(
            self.body
                .get(self.at..next)
                .is_some_and(|p| p.iter().all(|b| *b == 0)),
        )?;
        self.at = next;
        Ok(())
    }
    fn take(&mut self, n: usize) -> Observation<&'a [u8]> {
        let bytes = self.body.get(self.at..self.at + n).ok_or(Missing)?;
        self.at += n;
        Ok(bytes)
    }
    fn u32(&mut self) -> Observation<u32> {
        self.align(4)?;
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| Missing)?,
        ))
    }
    fn len(&mut self) -> Observation<usize> {
        usize::try_from(self.u32()?).map_err(|_| Missing)
    }
    fn string(&mut self) -> Observation<String> {
        let len = self.len()?;
        let value = self.take(len)?;
        require(!value.contains(&0) && self.take(1)? == [0])?;
        String::from_utf8(value.to_vec()).map_err(|_| Missing)
    }
}

const EXEC_SIGNATURE: &[u8] = b"a(sasbttttuii)";

/// Decode the `ExecStart` property variant, `a(sasbttttuii)`. Timestamps,
/// PID and status are runtime values and are skipped, not trusted.
pub(super) fn exec_start(body: &[u8]) -> Observation<Vec<Exec>> {
    exec_commands(body, wire::MAX, 8)
}

pub(super) fn exec_commands(
    body: &[u8],
    max_bytes: usize,
    max_records: usize,
) -> Observation<Vec<Exec>> {
    let mut c = Cursor { body, at: 0 };
    let sig = c.take(1)?[0];
    require(
        usize::from(sig) == EXEC_SIGNATURE.len() && c.take(EXEC_SIGNATURE.len())? == EXEC_SIGNATURE,
    )?;
    require(c.take(1)? == [0])?;
    let bytes = c.len()?;
    c.align(8)?;
    let end = c.at.checked_add(bytes).ok_or(Missing)?;
    require(end == body.len() && bytes <= max_bytes)?;
    let mut records = Vec::new();
    while c.at < end {
        c.align(8)?;
        let path = c.string()?;
        let argv_bytes = c.len()?;
        let argv_end = c.at.checked_add(argv_bytes).ok_or(Missing)?;
        let mut argv = Vec::new();
        while c.at < argv_end {
            argv.push(c.string()?);
        }
        require(c.at == argv_end)?;
        let ignore = match c.u32()? {
            0 => false,
            1 => true,
            _ => return Err(Missing),
        };
        c.align(8)?;
        c.take(32)?; // four timestamps
        c.take(12)?; // PID, code, status
        records.push(Exec { path, argv, ignore });
        require(records.len() <= max_records)?;
    }
    require(c.at == end)?;
    Ok(records)
}

fn variant_u64(value: u64) -> Vec<u8> {
    let mut out = vec![1, b't', 0, 0, 0, 0, 0, 0];
    out.extend(value.to_le_bytes());
    out
}

fn variant_paths(paths: &[&str]) -> Vec<u8> {
    let mut payload = Vec::new();
    for path in paths {
        wire::string(&mut payload, path);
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

/// The manager calls one observation needs. [`Bus`] is the trusted one.
/// `None` refuses this sample before writing. `Err` loses the stream.
pub(super) trait Systemd {
    fn owner(&mut self, until: Ns) -> Observation<Option<String>>;
    fn property(
        &mut self,
        owner: &str,
        object: &str,
        interface: &str,
        name: &str,
        until: Ns,
    ) -> Observation<Option<Vec<u8>>>;
    fn quiet(&mut self, until: Ns) -> Observation<Option<()>>;
}

/// `GetUnitByPIDFD` for the original handle: the unit's invocation, only if
/// its object and ID are the expected ones.
///
/// `Ok(None)` is a pre-write peer exit or deadline, a complete D-Bus
/// error reply (it already exited, is in no unit) or a well-formed reply
/// naming another unit. The stream stays usable and the next peer may
/// proceed. `Err` is lost manager evidence.
pub(super) trait Invocation<H>: Systemd {
    fn invocation(
        &mut self,
        owner: &str,
        facts: &UnitFacts<'_>,
        original: &H,
        until: Ns,
    ) -> Observation<Option<Id>>;
}

impl Invocation<Pidfd> for Bus {
    fn invocation(
        &mut self,
        owner: &str,
        facts: &UnitFacts<'_>,
        original: &Pidfd,
        until: Ns,
    ) -> Observation<Option<Id>> {
        let reply = self.call_or_reject(
            &Method {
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
        Ok(reply.and_then(|body| wire::invocation(&body, facts.object, facts.id).ok()))
    }
}

impl Systemd for Bus {
    fn owner(&mut self, until: Ns) -> Observation<Option<String>> {
        self.owner_if_ready(until)
    }

    fn property(
        &mut self,
        owner: &str,
        object: &str,
        interface: &str,
        name: &str,
        until: Ns,
    ) -> Observation<Option<Vec<u8>>> {
        let mut body = Vec::new();
        wire::string(&mut body, interface);
        wire::string(&mut body, name);
        self.call_if_ready(
            &Method {
                destination: owner,
                path: object,
                interface: "org.freedesktop.DBus.Properties",
                member: "Get",
                input: "ss",
                output: "v",
            },
            &body,
            None,
            until,
        )
    }

    fn quiet(&mut self, until: Ns) -> Observation<Option<()>> {
        self.quiet_before(until)
    }
}

/// Live task identity of the original handle. [`Pidfd`] is the trusted one.
pub(super) trait Probe<H> {
    fn live(&mut self, original: &H, until: Ns) -> Observation<Task>;
}

impl Probe<Pidfd> for NativeProbe {
    fn live(&mut self, original: &Pidfd, until: Ns) -> Observation<Task> {
        original.live(until)
    }
}

/// The original socket peer's pidfd.
pub(super) struct NativeProbe;

pub(super) const REEXEC: u8 = 1;
pub(super) const LOST: u8 = 2;

/// Set when PID 1's unique bus name changed (`daemon-reexec`) or the bus
/// stream was lost. The pinned owner can never match again, so the
/// long-running `arx-lookup` must stop cleanly instead of refusing forever.
#[derive(Clone, Default)]
pub(super) struct ManagerWatch(Arc<AtomicU8>);

impl ManagerWatch {
    pub(super) fn set(&self, flag: u8) {
        self.0.fetch_or(flag, Ordering::SeqCst);
    }

    /// The manager can no longer observe the pinned owner.
    pub(super) fn changed(&self) -> bool {
        self.0.load(Ordering::SeqCst) != 0
    }

    pub(super) fn reexec(&self) -> bool {
        self.0.load(Ordering::SeqCst) & REEXEC != 0
    }
}

/// The production [`Manager`]. A bus error drops the stream for good and
/// reports it through [`ManagerWatch`]. A property that does not match
/// refuses this observation only.
pub(super) struct ProductionManager<'f, S, P, D> {
    facts: UnitFacts<'f>,
    identity: Identity,
    release: Digest,
    bus_id: Id,
    owner: String,
    systemd: Option<S>,
    probe: P,
    disk: D,
    // Per original peer: its invocation and main credentials may not change.
    first: Option<(FileId, Id, Credentials)>,
    watch: ManagerWatch,
}

/// The observed peer's facts for each local role.
pub(super) fn peer_facts(local: Role) -> UnitFacts<'static> {
    match local {
        Role::Candidate => SERVICE,
        Role::Service => CANDIDATE,
    }
}

impl<'f, D: Disk> ProductionManager<'f, Bus, NativeProbe, D> {
    /// One authenticated system bus connection for this local role. The
    /// returned manager carries the discovered bus ID and systemd owner,
    /// which become the enrolled pins.
    pub(super) fn connect(
        local: Role,
        facts: UnitFacts<'f>,
        identity: Identity,
        release: Digest,
        disk: D,
        until: Ns,
    ) -> Observation<Self> {
        let mut bus = Bus::open(Caller::of(local), until)?;
        let (bus_id, owner) = bus.identity(until)?;
        Ok(Self::new(
            bus,
            (bus_id, owner),
            facts,
            identity,
            release,
            NativeProbe,
            disk,
        ))
    }
}

impl<'f, S, P, D> ProductionManager<'f, S, P, D> {
    pub(super) fn new(
        systemd: S,
        (bus_id, owner): (Id, String),
        facts: UnitFacts<'f>,
        identity: Identity,
        release: Digest,
        probe: P,
        disk: D,
    ) -> Self {
        Self {
            facts,
            identity,
            release,
            bus_id,
            owner,
            systemd: Some(systemd),
            probe,
            disk,
            first: None,
            watch: ManagerWatch::default(),
        }
    }

    /// The discovered bus ID and systemd owner for the enrolled pins.
    pub(super) fn pinned(&self) -> (Id, &str) {
        (self.bus_id, &self.owner)
    }

    pub(super) fn watch(&self) -> ManagerWatch {
        self.watch.clone()
    }
}

impl<S: Systemd, P, D: Disk> ProductionManager<'_, S, P, D> {
    // Only errors lose the stream. Convert a clean refusal to Missing
    // outside inspect_err so both invocation samples keep the connection.
    fn bus<T>(&mut self, call: impl FnOnce(&mut S) -> Observation<Option<T>>) -> Observation<T> {
        let systemd = self.systemd.as_mut().ok_or(Missing)?;
        call(systemd)
            .inspect_err(|_| {
                self.systemd = None;
                self.watch.set(LOST);
            })?
            .ok_or(Missing)
    }

    fn get(&mut self, interface: &str, name: &str, until: Ns) -> Observation<Vec<u8>> {
        let (owner, object) = (self.owner.clone(), self.facts.object);
        self.bus(|s| s.property(&owner, object, interface, name, until))
    }

    fn expect(&mut self, interface: &str, name: &str, value: &[u8], until: Ns) -> Observation<()> {
        require(self.get(interface, name, until)? == value)
    }

    fn owner_unchanged(&mut self, until: Ns) -> Observation<()> {
        let owner = self.bus(|s| s.owner(until))?;
        if owner != self.owner {
            self.systemd = None;
            self.watch.set(REEXEC);
            return Err(Missing);
        }
        Ok(())
    }

    fn state(&mut self, main: Credentials, invocation: Id, until: Ns) -> Observation<()> {
        let f = self.facts;
        self.expect(
            UNIT_IFACE,
            "LoadState",
            &wire::variant_string("loaded"),
            until,
        )?;
        let active = self.get(UNIT_IFACE, "ActiveState", until)?;
        let sub = self.get(UNIT_IFACE, "SubState", until)?;
        require(
            f.states
                .iter()
                .any(|(a, s)| active == wire::variant_string(a) && sub == wire::variant_string(s)),
        )?;
        self.expect(
            SERVICE_IFACE,
            "Type",
            &wire::variant_string(f.service_type),
            until,
        )?;
        self.expect(
            SERVICE_IFACE,
            "MainPID",
            &wire::variant_u32(main.pid),
            until,
        )?;
        self.expect(UNIT_IFACE, "Id", &wire::variant_string(f.id), until)?;
        self.expect(
            UNIT_IFACE,
            "InvocationID",
            &wire::variant_id(invocation),
            until,
        )?;
        self.expect(
            UNIT_IFACE,
            "FragmentPath",
            &wire::variant_string(f.fragment),
            until,
        )?;
        let drop_ins: Vec<&str> = f.drop_ins.iter().map(|(path, _)| *path).collect();
        self.expect(UNIT_IFACE, "DropInPaths", &variant_paths(&drop_ins), until)?;
        self.expect(
            UNIT_IFACE,
            "NeedDaemonReload",
            &wire::variant_bool(false),
            until,
        )?;
        self.expect(
            SERVICE_IFACE,
            "NoNewPrivileges",
            &wire::variant_bool(true),
            until,
        )?;
        self.expect(
            SERVICE_IFACE,
            "DynamicUser",
            &wire::variant_bool(false),
            until,
        )?;
        if f.never_restarts {
            self.expect(SERVICE_IFACE, "Restart", &wire::variant_string("no"), until)?;
            self.expect(SERVICE_IFACE, "NRestarts", &wire::variant_u32(0), until)?;
        }
        if f.sealed {
            self.expect(
                SERVICE_IFACE,
                "MemoryDenyWriteExecute",
                &wire::variant_bool(true),
                until,
            )?;
        }
        self.expect(SERVICE_IFACE, "User", &wire::variant_string(f.user), until)?;
        self.expect(SERVICE_IFACE, "Group", &wire::variant_string(f.user), until)?;
        if let Identity::Static { uid, gid } = self.identity {
            self.expect(SERVICE_IFACE, "UID", &wire::variant_u32(uid), until)?;
            self.expect(SERVICE_IFACE, "GID", &wire::variant_u32(gid), until)?;
        }
        if f.no_capabilities {
            self.expect(
                SERVICE_IFACE,
                "CapabilityBoundingSet",
                &variant_u64(0),
                until,
            )?;
            self.expect(SERVICE_IFACE, "AmbientCapabilities", &variant_u64(0), until)?;
        }
        let exec = exec_start(&self.get(SERVICE_IFACE, "ExecStart", until)?)?;
        require(matches!(exec.as_slice(), [one]
            if !one.ignore
                && Some(one.path.as_str()) == f.exec_start.first().copied()
                && one.argv.iter().map(String::as_str).eq(f.exec_start.iter().copied())))
    }

    // The loaded definition matches the pinned on-disk bytes.
    fn definition(&mut self) -> Observation<Digest> {
        let f = self.facts;
        require(self.disk.read(f.fragment, TEXT_BYTES)?.0 == f.unit)?;
        for (path, bytes) in f.drop_ins {
            require(self.disk.read(path, TEXT_BYTES)?.0 == *bytes)?;
        }
        Ok(f.definition())
    }

    // The main task's own bounded procfs status, read between two pidfd
    // liveness checks of the same task: its PID and all four IDs, NNP, empty
    // capabilities for the lookup, and the lookup's seccomp seal.
    fn task(&mut self, main: Credentials) -> Observation<()> {
        let status = status_facts(&self.disk.status(main.pid)?)?;
        require(
            status.pid == main.pid
                && status.uids == [main.uid; 4]
                && status.gids == [main.gid; 4]
                && status.nnp
                && (!self.facts.no_capabilities || status.caps == [0; 5])
                && (!self.facts.sealed || sealed(&status)),
        )
    }

    fn sample<H>(&mut self, original: &H, until: Ns) -> Observation<Managed>
    where
        S: Invocation<H>,
        P: Probe<H>,
    {
        let task = self.probe.live(original, until)?;
        let main = self.identity.credentials(task)?;
        self.bus(|s| s.quiet(until))?;
        self.owner_unchanged(until)?;
        let (owner, facts) = (self.owner.clone(), self.facts);
        // A per-peer refusal keeps the stream; only lost evidence drops it.
        let invocation = self.bus(|s| s.invocation(&owner, &facts, original, until))?;
        require(invocation != [0; 16])?;
        self.state(main, invocation, until)?;
        let definition = self.definition()?;
        self.task(main)?;
        require(self.bus(|s| s.invocation(&owner, &facts, original, until))? == invocation)?;
        self.owner_unchanged(until)?;
        require(self.probe.live(original, until)? == task)?;
        self.bus(|s| s.quiet(until))?;
        if let Some((pidfs, old, credentials)) = self.first
            && pidfs == task.pidfs
        {
            require(old == invocation && credentials == main)?;
        }
        self.first = Some((task.pidfs, invocation, main));
        Ok(Managed {
            epoch: Epoch {
                boot: self.disk.boot()?,
                release: self.release,
            },
            bus_id: self.bus_id,
            owner: self.owner.clone(),
            unit: Unit {
                object: self.facts.object.to_owned(),
                id: self.facts.id.to_owned(),
                definition,
            },
            invocation,
            // The accepted live state pair, including `activating/start`
            // for the candidate before it signals readiness.
            active: true,
            running: true,
            main,
        })
    }
}

impl<H, S: Invocation<H>, P: Probe<H>, D: Disk> Manager<H> for ProductionManager<'_, S, P, D> {
    fn observe(&mut self, original: &H, until: Ns) -> Observation<Managed> {
        self.sample(original, until)
    }
}

#[cfg(test)]
#[path = "manager_production_tests.rs"]
pub(super) mod tests;
