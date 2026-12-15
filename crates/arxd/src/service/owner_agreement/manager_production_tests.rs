use super::super::enrollment_production::tests::FakeDisk;
use super::*;
use std::collections::BTreeMap;

const OWNER: &str = ":1.7";
const INVOCATION: Id = [0x42; 16];
const PIDFS: FileId = FileId { dev: 9, ino: 77 };
const PID: u32 = 4242;
const LOOKUP: (u32, u32) = (982, 982);

fn task(ids: (u32, u32)) -> Task {
    Task {
        pidfs: PIDFS,
        pid: PID,
        tgid: PID,
        uids: [ids.0; 4],
        gids: [ids.1; 4],
        exited: false,
    }
}

/// Encode one `a(sasbttttuii)` variant, as systemd does.
pub(in super::super) fn encode_exec(records: &[(&str, &[&str], bool)]) -> Vec<u8> {
    fn align(out: &mut Vec<u8>, to: usize) {
        out.resize(out.len().next_multiple_of(to), 0);
    }
    let mut out = Vec::new();
    wire::signature(&mut out, "a(sasbttttuii)");
    align(&mut out, 4);
    let length_at = out.len();
    out.extend([0; 4]);
    align(&mut out, 8);
    let start = out.len();
    for (path, argv, ignore) in records {
        align(&mut out, 8);
        wire::string(&mut out, path);
        align(&mut out, 4);
        let argv_at = out.len();
        out.extend([0; 4]);
        let argv_start = out.len();
        for arg in *argv {
            wire::string(&mut out, arg);
        }
        let argv_len = u32::try_from(out.len() - argv_start).unwrap();
        out[argv_at..argv_at + 4].copy_from_slice(&argv_len.to_le_bytes());
        align(&mut out, 4);
        out.extend(u32::from(*ignore).to_le_bytes());
        align(&mut out, 8);
        for stamp in [11u64, 12, 13, 14] {
            out.extend(stamp.to_le_bytes());
        }
        out.extend(PID.to_le_bytes());
        out.extend(1i32.to_le_bytes());
        out.extend(0i32.to_le_bytes());
    }
    let len = u32::try_from(out.len() - start).unwrap();
    out[length_at..length_at + 4].copy_from_slice(&len.to_le_bytes());
    out
}

#[derive(Clone)]
struct Fake {
    owners: Vec<String>,
    /// Scripted `GetUnitByPIDFD` answers; `None` is a per-peer refusal.
    invocations: Vec<Option<Id>>,
    properties: BTreeMap<&'static str, Vec<u8>>,
    fail: Option<&'static str>,
    calls: usize,
}

impl Fake {
    fn good(facts: &UnitFacts<'_>, identity: Identity) -> Self {
        let mut p = BTreeMap::new();
        p.insert("LoadState", wire::variant_string("loaded"));
        p.insert("ActiveState", wire::variant_string("active"));
        p.insert("SubState", wire::variant_string("running"));
        p.insert("Type", wire::variant_string(facts.service_type));
        p.insert("MainPID", wire::variant_u32(PID));
        p.insert("Id", wire::variant_string(facts.id));
        p.insert("InvocationID", wire::variant_id(INVOCATION));
        p.insert("FragmentPath", wire::variant_string(facts.fragment));
        let drop_ins: Vec<&str> = facts.drop_ins.iter().map(|(path, _)| *path).collect();
        p.insert("DropInPaths", variant_paths(&drop_ins));
        p.insert("NeedDaemonReload", wire::variant_bool(false));
        p.insert("NoNewPrivileges", wire::variant_bool(true));
        p.insert("DynamicUser", wire::variant_bool(false));
        if facts.never_restarts {
            p.insert("Restart", wire::variant_string("no"));
            p.insert("NRestarts", wire::variant_u32(0));
        }
        if facts.sealed {
            p.insert("MemoryDenyWriteExecute", wire::variant_bool(true));
        }
        p.insert("User", wire::variant_string(facts.user));
        p.insert("Group", wire::variant_string(facts.user));
        if let Identity::Static { uid, gid } = identity {
            p.insert("UID", wire::variant_u32(uid));
            p.insert("GID", wire::variant_u32(gid));
        }
        p.insert("CapabilityBoundingSet", variant_u64(0));
        p.insert("AmbientCapabilities", variant_u64(0));
        p.insert(
            "ExecStart",
            encode_exec(&[(facts.exec_start[0], facts.exec_start, false)]),
        );
        Self {
            owners: Vec::new(),
            invocations: Vec::new(),
            properties: p,
            fail: None,
            calls: 0,
        }
    }
}

impl Systemd for Fake {
    fn owner(&mut self, _: Ns) -> Observation<Option<String>> {
        self.calls += 1;
        Ok(Some(if self.owners.is_empty() {
            OWNER.to_owned()
        } else {
            self.owners.remove(0)
        }))
    }
    fn property(
        &mut self,
        owner: &str,
        object: &str,
        _: &str,
        name: &str,
        _: Ns,
    ) -> Observation<Option<Vec<u8>>> {
        self.calls += 1;
        require(owner == OWNER && self.fail != Some(name))?;
        assert!(object.starts_with("/org/freedesktop/systemd1/unit/"));
        self.properties.get(name).cloned().map(Some).ok_or(Missing)
    }
    fn quiet(&mut self, _: Ns) -> Observation<Option<()>> {
        Ok(Some(()))
    }
}

impl Invocation<Task> for Fake {
    fn invocation(
        &mut self,
        owner: &str,
        _: &UnitFacts<'_>,
        _: &Task,
        _: Ns,
    ) -> Observation<Option<Id>> {
        self.calls += 1;
        require(owner == OWNER && self.fail != Some("GetUnitByPIDFD"))?;
        Ok(if self.invocations.is_empty() {
            Some(INVOCATION)
        } else {
            self.invocations.remove(0)
        })
    }
}

struct Echo;
impl Probe<Task> for Echo {
    fn live(&mut self, original: &Task, _: Ns) -> Observation<Task> {
        Ok(*original)
    }
}

/// A kernel-shaped `/proc/<pid>/status` for task `PID` with `ids`.
fn status_of(ids: (u32, u32), nnp: bool, seccomp: u8, caps: u64) -> Vec<u8> {
    let (u, g) = ids;
    format!(
        "Name:\tx\nUmask:\t0000\nState:\tS (sleeping)\nTgid:\t{PID}\nNgid:\t0\nPid:\t{PID}\n\
         PPid:\t1\nUid:\t{u}\t{u}\t{u}\t{u}\nGid:\t{g}\t{g}\t{g}\t{g}\n\
         CapInh:\t{caps:016x}\nCapPrm:\t{caps:016x}\nCapEff:\t{caps:016x}\n\
         CapBnd:\t{caps:016x}\nCapAmb:\t{caps:016x}\nNoNewPrivs:\t{}\n\
         Seccomp:\t{seccomp}\nSeccomp_filters:\t{}\n",
        u8::from(nnp),
        u8::from(seccomp == 2),
    )
    .into_bytes()
}

fn status(nnp: bool, caps: u64) -> Vec<u8> {
    status_of((0, 0), nnp, 2, caps)
}

/// A host whose observed main task is the right identity for `local`.
fn disk_for(local: Role, nnp: bool, seccomp: u8, caps: u64) -> FakeDisk {
    let disk = FakeDisk::release();
    let ids = match local {
        Role::Service => (0, 0),
        Role::Candidate => LOOKUP,
    };
    disk.0
        .borrow_mut()
        .status
        .insert(PID, status_of(ids, nnp, seccomp, caps));
    disk
}

fn disk(nnp: bool, caps: u64) -> FakeDisk {
    disk_for(Role::Service, nnp, 2, caps)
}

fn lookup_disk(nnp: bool, caps: u64) -> FakeDisk {
    disk_for(Role::Candidate, nnp, 2, caps)
}

type Rig = ProductionManager<'static, Fake, Echo, FakeDisk>;

fn rig(local: Role, fake: Fake, disk: FakeDisk) -> Rig {
    let (identity, _) = roles(local);
    ProductionManager::new(
        fake,
        ([5; 16], OWNER.to_owned()),
        peer_facts(local),
        identity,
        [6; 32],
        Echo,
        disk,
    )
}

// The observed identity and its task, per local role.
fn roles(local: Role) -> (Identity, Task) {
    match local {
        Role::Service => (Identity::Root, task((0, 0))),
        Role::Candidate => (
            Identity::Static {
                uid: LOOKUP.0,
                gid: LOOKUP.1,
            },
            task(LOOKUP),
        ),
    }
}

fn good(local: Role) -> Fake {
    Fake::good(&peer_facts(local), roles(local).0)
}

fn observe(m: &mut Rig, local: Role) -> Observation<Managed> {
    m.observe(&roles(local).1, u64::MAX)
}

#[test]
fn the_candidate_is_accepted_while_activating_or_running() {
    for (active, sub) in [("active", "running"), ("activating", "start")] {
        let mut fake = good(Role::Service);
        fake.properties
            .insert("ActiveState", wire::variant_string(active));
        fake.properties
            .insert("SubState", wire::variant_string(sub));
        let mut m = rig(Role::Service, fake, disk(true, 0x1c1));
        let managed = observe(&mut m, Role::Service).unwrap();
        assert!(managed.active && managed.running);
        assert_eq!(managed.unit.id, "arxd.service");
        assert_eq!(managed.unit.definition, CANDIDATE.definition());
        assert_eq!(managed.invocation, INVOCATION);
        assert!(
            managed.main
                == Credentials {
                    pid: PID,
                    uid: 0,
                    gid: 0
                }
        );
        assert!(managed.epoch.boot == super::super::enrollment_production::tests::BOOT);
        assert!(managed.epoch.release == [6; 32]);
        assert_eq!((managed.bus_id, managed.owner.as_str()), ([5; 16], OWNER));
    }
}

#[test]
fn other_states_and_wrong_unit_facts_refuse() {
    for (active, sub) in [
        ("failed", "failed"),
        ("inactive", "dead"),
        ("deactivating", "stop-sigterm"),
        ("activating", "running"),
        ("active", "start"),
        ("reloading", "reload"),
    ] {
        let mut fake = good(Role::Service);
        fake.properties
            .insert("ActiveState", wire::variant_string(active));
        fake.properties
            .insert("SubState", wire::variant_string(sub));
        let mut m = rig(Role::Service, fake, disk(true, 0));
        assert!(observe(&mut m, Role::Service).is_err(), "{active}/{sub}");
    }
    // The lookup service must be fully running.
    let mut fake = good(Role::Candidate);
    fake.properties
        .insert("ActiveState", wire::variant_string("activating"));
    fake.properties
        .insert("SubState", wire::variant_string("start"));
    assert!(
        observe(
            &mut rig(Role::Candidate, fake, lookup_disk(true, 0)),
            Role::Candidate
        )
        .is_err()
    );

    let other_drop_in = variant_paths(&["/etc/systemd/system/arxd.service.d/99-extra.conf"]);
    let two_drop_ins = variant_paths(&[
        owner_query::DROPIN_PATH,
        "/run/systemd/system/arxd.service.d/override.conf",
    ]);
    for (name, value) in [
        ("Type", wire::variant_string("exec")),
        ("Type", wire::variant_string("simple")),
        ("LoadState", wire::variant_string("masked")),
        ("NeedDaemonReload", wire::variant_bool(true)),
        ("DropInPaths", variant_paths(&[])),
        ("DropInPaths", other_drop_in),
        ("DropInPaths", two_drop_ins),
        (
            "FragmentPath",
            wire::variant_string("/run/systemd/transient/arxd.service"),
        ),
        ("NoNewPrivileges", wire::variant_bool(false)),
        ("DynamicUser", wire::variant_bool(true)),
        ("User", wire::variant_string("root")),
        ("Id", wire::variant_string("arx-lookup.service")),
        ("MainPID", wire::variant_u32(PID + 1)),
        ("InvocationID", wire::variant_id([0x43; 16])),
        (
            "ExecStart",
            encode_exec(&[(ARXD_EXEC[0], &ARXD_EXEC[..3], false)]),
        ),
        ("ExecStart", encode_exec(&[(ARXD_EXEC[0], ARXD_EXEC, true)])),
        (
            "ExecStart",
            encode_exec(&[("/usr/bin/env", ARXD_EXEC, false)]),
        ),
        (
            "ExecStart",
            encode_exec(&[
                (ARXD_EXEC[0], ARXD_EXEC, false),
                (ARXD_EXEC[0], ARXD_EXEC, false),
            ]),
        ),
        ("ActiveState", wire::variant_u32(1)),
    ] {
        let mut fake = good(Role::Service);
        fake.properties.insert(name, value);
        let mut m = rig(Role::Service, fake, disk(true, 0));
        assert!(observe(&mut m, Role::Service).is_err(), "{name}");
        // A mismatched property keeps the bus: it is a consistent answer.
        assert!(!m.watch().changed(), "{name}");
    }
}

#[test]
fn the_lookup_service_needs_its_static_identity_and_no_capabilities() {
    let mut m = rig(Role::Candidate, good(Role::Candidate), lookup_disk(true, 0));
    let managed = observe(&mut m, Role::Candidate).unwrap();
    assert!(
        managed.main
            == Credentials {
                pid: PID,
                uid: 982,
                gid: 982
            }
    );
    assert_eq!(managed.unit.definition, SERVICE.definition());

    for (name, value) in [
        ("UID", wire::variant_u32(983)),
        ("GID", wire::variant_u32(0)),
        ("User", wire::variant_string("nobody")),
        ("CapabilityBoundingSet", variant_u64(1 << 21)),
        ("AmbientCapabilities", variant_u64(1)),
        (
            "DropInPaths",
            variant_paths(&["/etc/systemd/system/arx-lookup.service.d/x.conf"]),
        ),
        (
            "ExecStart",
            encode_exec(&[(LOOKUP_EXEC[0], &[LOOKUP_EXEC[0], "--x"][..], false)]),
        ),
    ] {
        let mut fake = good(Role::Candidate);
        fake.properties.insert(name, value);
        assert!(
            observe(
                &mut rig(Role::Candidate, fake, lookup_disk(true, 0)),
                Role::Candidate
            )
            .is_err()
        );
    }
    // Live task facts: NNP and all five capability sets empty.
    for disk in [lookup_disk(false, 0), lookup_disk(true, 1)] {
        let mut m = rig(Role::Candidate, good(Role::Candidate), disk);
        assert!(observe(&mut m, Role::Candidate).is_err());
    }
    // The candidate needs NNP but keeps its limited-root capabilities.
    let mut m = rig(Role::Service, good(Role::Service), disk(false, 0x1c1));
    assert!(observe(&mut m, Role::Service).is_err());
}

#[test]
fn a_changed_on_disk_unit_or_drop_in_refuses() {
    for (path, ino) in [(CANDIDATE.fragment, 12), (CANDIDATE.drop_ins[0].0, 13)] {
        let disk = disk(true, 0);
        disk.put(path, b"[Service]\nExecStart=/bin/sh\n", ino);
        let mut m = rig(Role::Service, good(Role::Service), disk);
        assert!(observe(&mut m, Role::Service).is_err());
    }
    let disk = lookup_disk(true, 0);
    disk.remove(SERVICE.fragment);
    let mut m = rig(Role::Candidate, good(Role::Candidate), disk);
    assert!(observe(&mut m, Role::Candidate).is_err());
}

#[test]
fn wrong_task_credentials_refuse() {
    let mut m = rig(Role::Service, good(Role::Service), disk(true, 0));
    for ids in [(1000, 1000), (0, 1), (982, 982)] {
        assert!(m.observe(&task(ids), u64::MAX).is_err());
    }
    let mut mixed = task((0, 0));
    mixed.uids[3] = 1;
    assert!(m.observe(&mixed, u64::MAX).is_err());
    let mut thread = task((0, 0));
    thread.tgid = PID - 1;
    assert!(m.observe(&thread, u64::MAX).is_err());
    let mut exited = task((0, 0));
    exited.exited = true;
    assert!(m.observe(&exited, u64::MAX).is_err());
    assert!(m.observe(&task((0, 0)), u64::MAX).is_ok());
}

#[test]
fn identity_classes_are_closed() {
    assert!(Identity::Root.credentials(task((0, 0))).is_ok());
    assert!(Identity::Root.credentials(task((982, 982))).is_err());
    let lookup = Identity::Static { uid: 982, gid: 982 };
    assert!(lookup.credentials(task((982, 982))).is_ok());
    assert!(lookup.credentials(task((0, 0))).is_err());
    for (uid, gid) in [(0, 0), (1000, 1000), (982, 983)] {
        let class = Identity::Static { uid, gid };
        assert!(class.credentials(task((uid, gid))).is_err());
    }
    let mut init = task((0, 0));
    (init.pid, init.tgid) = (1, 1);
    assert!(Identity::Root.credentials(init).is_err());
}

#[test]
fn invocation_main_pid_or_owner_change_between_samples_refuses() {
    // InvocationID differs between the lookup and the end-of-sample recheck.
    let mut fake = good(Role::Service);
    fake.invocations = vec![Some(INVOCATION), Some([0x43; 16])];
    assert!(observe(&mut rig(Role::Service, fake, disk(true, 0)), Role::Service).is_err());

    // A second sample of the same peer with a new invocation.
    let mut rig1 = rig(Role::Service, good(Role::Service), disk(true, 0));
    assert!(observe(&mut rig1, Role::Service).is_ok());
    let next = [0x44; 16];
    let fake = rig1.systemd.as_mut().unwrap();
    fake.invocations = vec![Some(next), Some(next)];
    fake.properties
        .insert("InvocationID", wire::variant_id(next));
    assert!(observe(&mut rig1, Role::Service).is_err());
    // A different original peer may carry another invocation.
    rig1.systemd.as_mut().unwrap().invocations = vec![Some(next), Some(next)];
    let mut other = task((0, 0));
    other.pidfs = FileId { dev: 9, ino: 78 };
    assert!(rig1.observe(&other, u64::MAX).is_ok());

    // The same peer's main task changes: refused by MainPID and continuity.
    let mut rig2 = rig(Role::Service, good(Role::Service), disk(true, 0));
    assert!(observe(&mut rig2, Role::Service).is_ok());
    let mut moved = task((0, 0));
    (moved.pid, moved.tgid) = (PID + 1, PID + 1);
    assert!(rig2.observe(&moved, u64::MAX).is_err());

    // PID 1's unique name changed (daemon-reexec): refuse and report it.
    let mut fake = good(Role::Service);
    fake.owners = vec![":1.99".to_owned()];
    let mut rig3 = rig(Role::Service, fake, disk(true, 0));
    assert!(observe(&mut rig3, Role::Service).is_err());
    assert!(rig3.systemd.is_none());
    assert!(rig3.watch().reexec() && rig3.watch().changed());
    // Also when it changes after the first owner check of a sample.
    let mut fake = good(Role::Service);
    fake.owners = vec![OWNER.to_owned(), ":1.99".to_owned()];
    let mut rig4 = rig(Role::Service, fake, disk(true, 0));
    assert!(observe(&mut rig4, Role::Service).is_err());
    assert!(rig4.systemd.is_none());
    assert!(rig4.watch().reexec());
}

#[test]
fn a_per_peer_invocation_refusal_keeps_the_stream_for_the_next_peer() {
    for script in [vec![None], vec![Some(INVOCATION), None]] {
        let mut fake = good(Role::Service);
        fake.invocations = script;
        let mut m = rig(Role::Service, fake, disk(true, 0));
        let watch = m.watch();
        // The departed or foreign peer refuses this observation only.
        assert!(observe(&mut m, Role::Service).is_err());
        assert!(!watch.changed() && m.systemd.is_some());
        // A later valid peer on the same manager proceeds.
        assert!(observe(&mut m, Role::Service).is_ok());
        assert!(!watch.changed());
    }
}

mod peer_exit {
    use super::super::super::{
        Clock, bus_production::tests::serve_manager, native_transport::Monotonic,
    };
    use super::*;
    use rustix::{
        event::{PollFd, PollFlags, Timespec, poll},
        process::{Pid, PidfdFlags, getpid, pidfd_open},
    };
    use std::{
        io::{ErrorKind, Read, Write},
        os::{fd::AsFd, unix::net::UnixStream},
        process::{Child, Command, Stdio},
        thread,
    };

    // Use real pidfd liveness, with the same synthetic credentials and
    // disk facts as the other manager tests. No PIDFD_GET_INFO required.
    impl Probe<Pidfd> for Echo {
        fn live(&mut self, original: &Pidfd, _: Ns) -> Observation<Task> {
            let mut fds = [PollFd::new(original, PollFlags::IN)];
            require(poll(&mut fds, Some(&Timespec::default()))? == 0)?;
            Ok(task((0, 0)))
        }
    }

    fn handle(pid: Pid) -> Pidfd {
        let fd = pidfd_open(pid, PidfdFlags::empty()).unwrap();
        Pidfd::duplicate(fd.as_fd()).unwrap()
    }

    fn peer(status: i32) -> (Child, Pidfd) {
        let child = Command::new("/bin/sh")
            .args(["-c", &format!("read -r line; exit {status}")])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        (child, handle(pid))
    }

    fn pair() -> (ProductionManager<'static, Bus, Echo, FakeDisk>, UnixStream) {
        let (client, server) = UnixStream::pair().unwrap();
        let manager = ProductionManager::new(
            Bus::over_test_socket(client.into()),
            ([5; 16], OWNER.to_owned()),
            CANDIDATE,
            Identity::Root,
            [6; 32],
            Echo,
            disk(true, 0),
        );
        (manager, server)
    }

    fn until() -> Ns {
        Monotonic.now().unwrap() + 5_000_000_000
    }

    fn property_name(body: &[u8]) -> &str {
        for interface in [UNIT_IFACE, SERVICE_IFACE] {
            let mut prefix = Vec::new();
            wire::string(&mut prefix, interface);
            prefix.resize(prefix.len().next_multiple_of(4), 0);
            if let Some(name) = body.strip_prefix(prefix.as_slice()) {
                return wire::single_string(name).unwrap();
            }
        }
        panic!("unknown property interface");
    }

    #[test]
    fn exit_before_either_pidfd_send_refuses_only_that_peer() {
        for (trigger, prior_calls) in [("GetNameOwner", 0), ("ExecStart", 1)] {
            for status in [3, 0] {
                let (mut manager, server) = pair();
                let watch = manager.watch();
                let (mut child, original) = peer(status);
                let responder = thread::spawn(move || {
                    let properties = good(Role::Service).properties;
                    let mut exited = false;
                    let mut calls = 0;
                    serve_manager(server, |member, body| {
                        let name = if member == "Get" {
                            property_name(body)
                        } else {
                            member
                        };
                        // Wait for exit before releasing the reply immediately
                        // preceding the selected GetUnitByPIDFD call.
                        if !exited && name == trigger {
                            assert_eq!(calls, prior_calls);
                            assert_eq!(child.wait().unwrap().code(), Some(status));
                            exited = true;
                        }
                        let mut reply = Vec::new();
                        match member {
                            "GetNameOwner" => {
                                wire::string(&mut reply, OWNER);
                                ("s", reply)
                            }
                            "GetUnitByPIDFD" => {
                                calls += 1;
                                wire::string(&mut reply, CANDIDATE.object);
                                wire::string(&mut reply, CANDIDATE.id);
                                reply.resize(reply.len().next_multiple_of(4), 0);
                                reply.extend(16u32.to_le_bytes());
                                reply.extend(INVOCATION);
                                ("osay", reply)
                            }
                            "Get" => ("v", properties[name].clone()),
                            _ => panic!("unexpected method"),
                        }
                    });
                    assert!(exited);
                    assert_eq!(calls, prior_calls + 2);
                });
                assert!(matches!(manager.observe(&original, until()), Err(Missing)));
                assert!(manager.systemd.is_some() && !watch.changed());
                let next = manager.observe(&handle(getpid()), until()).unwrap();
                assert_eq!(next.invocation, INVOCATION);
                assert!(!watch.changed());
                drop(manager);
                responder.join().unwrap();
            }
        }
    }

    #[test]
    fn hangup_wins_over_a_readable_pidfd_even_at_expiry() {
        let (mut child, original) = peer(3);
        assert_eq!(child.wait().unwrap().code(), Some(3));
        for deadline in [until(), 0] {
            let (mut manager, server) = pair();
            drop(server);
            let watch = manager.watch();
            assert!(
                manager
                    .bus(|s| s.invocation(OWNER, &CANDIDATE, &original, deadline))
                    .is_err()
            );
            assert!(manager.systemd.is_none() && watch.changed() && !watch.reexec());
        }
    }

    #[test]
    fn only_an_unwritten_deadline_keeps_the_stream() {
        let (mut manager, mut server) = pair();
        let watch = manager.watch();
        let live = handle(getpid());
        assert!(manager.observe(&live, 0).is_err());
        assert!(manager.owner_unchanged(0).is_err());
        assert!(manager.get(UNIT_IFACE, "Id", 0).is_err());
        assert!(
            manager
                .bus(|s| s.invocation(OWNER, &CANDIDATE, &live, 0))
                .is_err()
        );
        assert!(manager.systemd.is_some() && !watch.changed());
        server.set_nonblocking(true).unwrap();
        let mut byte = [0];
        assert_eq!(
            server.read(&mut byte).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        // Leave the request unanswered. A timeout reading the reply must
        // discard the bus even if no reply bytes have arrived yet.
        let deadline = Monotonic.now().unwrap() + 250_000_000;
        assert!(
            manager
                .bus(|s| s.invocation(OWNER, &CANDIDATE, &live, deadline))
                .is_err()
        );
        assert_eq!(server.read(&mut byte).unwrap(), 1);
        assert!(manager.systemd.is_none() && watch.changed() && !watch.reexec());
    }

    #[test]
    fn a_truncated_reply_loses_the_stream() {
        let (mut manager, mut server) = pair();
        let watch = manager.watch();
        let responder = thread::spawn(move || {
            let mut header = [0; 16];
            server.read_exact(&mut header).unwrap();
            assert_eq!(header[1], 1);
            server.write_all(b"short").unwrap();
            server.shutdown(std::net::Shutdown::Write).unwrap();
        });
        let live = handle(getpid());
        assert!(
            manager
                .bus(|s| s.invocation(OWNER, &CANDIDATE, &live, until()))
                .is_err()
        );
        responder.join().unwrap();
        assert!(manager.systemd.is_none() && watch.changed() && !watch.reexec());
    }

    #[test]
    fn an_unexpected_frame_still_loses_the_stream() {
        let (mut manager, mut server) = pair();
        server.write_all(b"unexpected").unwrap();
        assert!(manager.observe(&handle(getpid()), until()).is_err());
        assert!(manager.systemd.is_none() && manager.watch().changed());
    }
}

#[test]
fn the_lookup_must_never_restart_and_deny_write_execute() {
    assert!(
        observe(
            &mut rig(Role::Candidate, good(Role::Candidate), lookup_disk(true, 0)),
            Role::Candidate
        )
        .is_ok()
    );
    // Matching unit bytes, but a live policy or history that differs.
    for (name, value) in [
        ("Restart", wire::variant_string("on-failure")),
        ("Restart", wire::variant_string("always")),
        ("NRestarts", wire::variant_u32(1)),
        ("MemoryDenyWriteExecute", wire::variant_bool(false)),
    ] {
        let mut fake = good(Role::Candidate);
        fake.properties.insert(name, value);
        let mut m = rig(Role::Candidate, fake, lookup_disk(true, 0));
        assert!(observe(&mut m, Role::Candidate).is_err(), "{name}");
        assert!(!m.watch().changed(), "{name}");
    }
    for name in ["Restart", "NRestarts", "MemoryDenyWriteExecute"] {
        let mut fake = good(Role::Candidate);
        fake.properties.remove(name);
        assert!(
            observe(
                &mut rig(Role::Candidate, fake, lookup_disk(true, 0)),
                Role::Candidate
            )
            .is_err(),
            "{name}"
        );
    }
    // The root candidate is not held to the lookup's restart policy.
    let mut fake = good(Role::Service);
    fake.properties
        .insert("Restart", wire::variant_string("on-failure"));
    assert!(observe(&mut rig(Role::Service, fake, disk(true, 0)), Role::Service).is_ok());
}

#[test]
fn every_sample_needs_the_lookups_live_seccomp_seal() {
    // NoNewPrivs and filter-mode seccomp are both required, on every sample.
    for (nnp, seccomp) in [(true, 0), (true, 1), (false, 2), (false, 0)] {
        let disk = disk_for(Role::Candidate, nnp, seccomp, 0);
        let mut m = rig(Role::Candidate, good(Role::Candidate), disk);
        assert!(observe(&mut m, Role::Candidate).is_err(), "{nnp} {seccomp}");
    }
    let disk = lookup_disk(true, 0);
    let mut m = rig(Role::Candidate, good(Role::Candidate), disk.clone());
    assert!(observe(&mut m, Role::Candidate).is_ok());
    // The seal is gone at the next sample: refused.
    disk.0
        .borrow_mut()
        .status
        .insert(PID, status_of(LOOKUP, true, 0, 0));
    assert!(observe(&mut m, Role::Candidate).is_err());
    // A status without any Seccomp line, or unreadable, refuses.
    let text = String::from_utf8(status_of(LOOKUP, true, 2, 0)).unwrap();
    disk.0
        .borrow_mut()
        .status
        .insert(PID, text.replace("Seccomp:\t2\n", "").into_bytes());
    assert!(observe(&mut m, Role::Candidate).is_err());
    disk.0.borrow_mut().status.remove(&PID);
    assert!(observe(&mut m, Role::Candidate).is_err());
    // The root candidate needs NNP but no lookup seal.
    let disk = disk_for(Role::Service, true, 0, 0x1c1);
    assert!(
        observe(
            &mut rig(Role::Service, good(Role::Service), disk),
            Role::Service
        )
        .is_ok()
    );
}

#[test]
fn the_status_must_describe_the_observed_task() {
    // Another PID's or another identity's status refuses.
    let text = String::from_utf8(status_of(LOOKUP, true, 2, 0)).unwrap();
    for bad in [
        text.replace(&format!("Pid:\t{PID}\n"), &format!("Pid:\t{}\n", PID + 1)),
        text.replace("Uid:\t982\t982\t982\t982", "Uid:\t982\t982\t0\t982"),
        text.replace("Gid:\t982\t982\t982\t982", "Gid:\t983\t983\t983\t983"),
    ] {
        let disk = lookup_disk(true, 0);
        disk.0.borrow_mut().status.insert(PID, bad.into_bytes());
        let mut m = rig(Role::Candidate, good(Role::Candidate), disk);
        assert!(observe(&mut m, Role::Candidate).is_err());
    }
}

#[test]
fn a_bus_error_drops_the_stream_for_good() {
    let mut fake = good(Role::Service);
    fake.fail = Some("GetUnitByPIDFD");
    let mut m = rig(Role::Service, fake, disk(true, 0));
    let watch = m.watch();
    assert!(!watch.changed());
    assert!(observe(&mut m, Role::Service).is_err());
    assert!(watch.changed() && !watch.reexec());
    assert!(m.systemd.is_none());
    // Nothing reconnects: every later observation refuses.
    assert!(observe(&mut m, Role::Service).is_err());
}

#[test]
fn drop_in_lists_encode_like_the_shared_codec() {
    let one = owner_query::DROPIN_PATH;
    assert_eq!(variant_paths(&[one]), wire::variant_path(one));
    let mut empty = Vec::new();
    wire::signature(&mut empty, "as");
    empty.extend([0; 4]);
    assert_eq!(variant_paths(&[]), empty);
    assert_ne!(variant_paths(&[one, one]), wire::variant_path(one));
}

#[test]
fn exec_start_records_decode_exactly() {
    let body = encode_exec(&[(ARXD_EXEC[0], ARXD_EXEC, false)]);
    let records = exec_start(&body).unwrap();
    assert_eq!(
        records,
        [Exec {
            path: ARXD_EXEC[0].to_owned(),
            argv: ARXD_EXEC.iter().map(|a| (*a).to_owned()).collect(),
            ignore: false,
        }]
    );
    let two = encode_exec(&[("/a", &["/a"][..], true), ("/b", &["/b", "c"][..], false)]);
    assert_eq!(exec_start(&two).unwrap().len(), 2);
    assert!(exec_start(&encode_exec(&[])).unwrap().is_empty());
    // Truncation, a trailing byte, nonzero padding or the wrong type refuse.
    assert!(exec_start(&body[..body.len() - 1]).is_err());
    let mut extra = body.clone();
    extra.push(0);
    assert!(exec_start(&extra).is_err());
    let mut padded = body.clone();
    padded[21] = 1;
    assert!(exec_start(&padded).is_err());
    let mut signature = body.clone();
    signature[3] = b'x';
    assert!(exec_start(&signature).is_err());
    assert!(exec_start(&wire::variant_string("x")).is_err());
}

#[test]
fn the_compiled_units_carry_the_pinned_exec_start_lines() {
    let line = |argv: &[&str]| format!("\nExecStart={}\n", argv.join(" "));
    let arxd = String::from_utf8(CANDIDATE.unit.to_vec()).unwrap();
    assert!(arxd.contains(&line(ARXD_EXEC)));
    let lookup = String::from_utf8(SERVICE.unit.to_vec()).unwrap();
    assert!(lookup.contains(&line(LOOKUP_EXEC)));
    assert!(lookup.contains("\nUser=arx-lookup\n") && lookup.contains("\nGroup=arx-lookup\n"));
    for directive in [
        "Type=notify",
        "Restart=no",
        "NoNewPrivileges=yes",
        "MemoryDenyWriteExecute=yes",
        "ProtectSystem=strict",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
    ] {
        assert!(lookup.contains(&format!("\n{directive}\n")), "{directive}");
    }
    let rights = String::from_utf8(owner_plan::DROPIN.to_vec()).unwrap();
    assert!(rights.contains("NoNewPrivileges=yes"));
    assert_eq!(CANDIDATE.drop_ins.len(), 1);
    assert!(SERVICE.drop_ins.is_empty());
    assert_ne!(CANDIDATE.definition(), SERVICE.definition());
    assert!(String::from_utf8_lossy(LOOKUP_SYSUSERS).contains("u! arx-lookup"));
}

#[test]
fn the_packaged_lookup_unit_is_the_pinned_unit_byte_for_byte() {
    // The installer ships the packaged file; the enrollment pins the literal.
    assert_eq!(owner_plan::LOOKUP_UNIT, LOOKUP_UNIT);
    assert_eq!(SERVICE.unit, owner_plan::LOOKUP_UNIT);
    assert_eq!(SERVICE.fragment, owner_plan::LOOKUP_UNIT_PATH);
    let unit = std::str::from_utf8(LOOKUP_UNIT).unwrap();
    for line in [
        "Type=notify",
        "NotifyAccess=main",
        "Restart=no",
        "User=arx-lookup",
        "Group=arx-lookup",
        "NoNewPrivileges=yes",
        "MemoryDenyWriteExecute=yes",
        "ProtectSystem=strict",
        "ProtectHome=read-only",
        "PrivateTmp=yes",
        "RemoveIPC=yes",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
    ] {
        assert_eq!(unit.lines().filter(|l| *l == line).count(), 1, "{line}");
    }
    assert!(!unit.contains("[Install]"));
}

#[test]
fn the_lookup_identity_is_one_locked_static_system_record() {
    use super::super::enrollment_production::tests::{GROUP, PASSWD};
    assert_eq!(
        lookup_identity(PASSWD, GROUP).unwrap(),
        Identity::Static { uid: 982, gid: 982 }
    );
    let lookup = "arx-lookup:x:982:982:Arxcovo account lookup:/:/usr/sbin/nologin\n";
    for (passwd, group) in [
        (String::new(), "arx-lookup:x:982:\n".to_owned()),
        (lookup.to_owned(), String::new()),
        (
            lookup.replace(":982:982:", ":0:0:"),
            "arx-lookup:x:0:\n".to_owned(),
        ),
        (
            lookup.replace(":982:982:", ":1000:1000:"),
            "arx-lookup:x:1000:\n".to_owned(),
        ),
        (
            lookup.replace(":982:982:", ":982:983:"),
            "arx-lookup:x:983:\n".to_owned(),
        ),
        (
            lookup.replace("/usr/sbin/nologin", "/bin/sh"),
            "arx-lookup:x:982:\n".to_owned(),
        ),
        (
            format!("{lookup}{lookup}"),
            "arx-lookup:x:982:\n".to_owned(),
        ),
        (
            format!("{lookup}alias:x:982:982::/:/usr/sbin/nologin\n"),
            "arx-lookup:x:982:\n".to_owned(),
        ),
        (lookup.to_owned(), "arx-lookup:x:982:owner\n".to_owned()),
        (
            lookup.to_owned(),
            "arx-lookup:x:982:\nother:x:982:\n".to_owned(),
        ),
        (lookup.to_owned(), "arx-lookup:x:981:\n".to_owned()),
        (
            lookup.replace(":982:982:", ":+982:982:"),
            "arx-lookup:x:982:\n".to_owned(),
        ),
        (
            format!("{lookup}broken:x:1\n"),
            "arx-lookup:x:982:\n".to_owned(),
        ),
        // An empty or a hash password field.
        (
            lookup.replace("arx-lookup:x:", "arx-lookup::"),
            "arx-lookup:x:982:\n".to_owned(),
        ),
        (
            lookup.replace("arx-lookup:x:", "arx-lookup:$6$salt$hash:"),
            "arx-lookup:x:982:\n".to_owned(),
        ),
        // Another account whose primary group is the lookup's.
        (
            format!("{lookup}other:x:1001:982::/home/other:/bin/sh\n"),
            "arx-lookup:x:982:\n".to_owned(),
        ),
    ] {
        assert!(
            lookup_identity(passwd.as_bytes(), group.as_bytes()).is_err(),
            "{passwd:?} {group:?}"
        );
    }
}

#[test]
fn locked_password_fields_pass_and_others_refuse() {
    // Accepted shadowed or locked passwd markers.
    let lookup = "arx-lookup:x:982:982:Arxcovo account lookup:/:/usr/sbin/nologin\n";
    for field in ["x", "*", "!", "!*", "!!"] {
        let passwd = lookup.replace(":x:", &format!(":{field}:"));
        assert!(
            lookup_identity(passwd.as_bytes(), b"arx-lookup:x:982:\n").is_ok(),
            "{field}"
        );
    }
    // The installed shadow lock, as systemd-sysusers writes `u!` (`!*`).
    let shadow =
        |field: &str| format!("root:*:20000:0:99999:7:::\narx-lookup:{field}:20000::::::\n");
    for field in ["!*", "!", "*", "!$6$salt$hash"] {
        assert!(lookup_locked(shadow(field).as_bytes()).is_ok(), "{field}");
    }
    for field in ["", "$6$salt$hash", "x"] {
        assert!(
            lookup_locked(shadow(field).as_bytes()).is_err(),
            "{field:?}"
        );
    }
    // No record, two records or a malformed line refuse.
    assert!(lookup_locked(b"root:*:20000:0:99999:7:::\n").is_err());
    let twice = format!("{}{}", shadow("!*"), "arx-lookup:!*:20000::::::\n");
    assert!(lookup_locked(twice.as_bytes()).is_err());
    assert!(lookup_locked(format!("{}broken:x\n", shadow("!*")).as_bytes()).is_err());
    assert!(lookup_locked(b"\xff").is_err());
}

#[test]
fn proc_status_facts_need_each_key_once() {
    let facts = status_facts(&status(true, 0)).unwrap();
    assert_eq!(
        facts,
        Status {
            pid: PID,
            uids: [0; 4],
            gids: [0; 4],
            nnp: true,
            seccomp: Some(2),
            caps: [0; 5],
        }
    );
    assert!(sealed(&facts));
    let facts = status_facts(&status_of(LOOKUP, false, 0, 0x1c1)).unwrap();
    assert_eq!(
        (facts.nnp, facts.seccomp, facts.caps),
        (false, Some(0), [0x1c1; 5])
    );
    assert_eq!(facts.uids, [982; 4]);
    assert!(!sealed(&facts));
    for (nnp, seccomp, expected) in [(true, 1, false), (false, 2, false), (true, 2, true)] {
        let facts = status_facts(&status_of(LOOKUP, nnp, seccomp, 0)).unwrap();
        assert_eq!(sealed(&facts), expected, "{nnp} {seccomp}");
    }
    let good = String::from_utf8(status(true, 0)).unwrap();
    // A kernel without the Seccomp line parses, but is never sealed.
    let unsealed = status_facts(good.replace("Seccomp:\t2\n", "").as_bytes()).unwrap();
    assert!(unsealed.seccomp.is_none() && !sealed(&unsealed));
    for bad in [
        good.replace("CapAmb:\t0000000000000000\n", ""),
        good.replace("NoNewPrivs:\t1\n", ""),
        good.replace("NoNewPrivs:\t1", "NoNewPrivs:\t2"),
        good.replace("Seccomp:\t2", "Seccomp:\t3"),
        good.replace("CapEff:\t0000000000000000", "CapEff:\t000000000000000"),
        good.replace(&format!("Pid:\t{PID}\n"), ""),
        good.replace("Uid:\t0\t0\t0\t0\n", "Uid:\t0\t0\t0\n"),
        good.replace("Gid:\t0\t0\t0\t0\n", ""),
        format!("{good}CapPrm:\t0000000000000000\n"),
        format!("{good}NoNewPrivs:\t1\n"),
        format!("{good}Seccomp:\t2\n"),
        format!("{good}Pid:\t{PID}\n"),
    ] {
        assert!(status_facts(bad.as_bytes()).is_err(), "{bad:?}");
    }
}

#[test]
fn caller_classes_follow_the_local_role() {
    assert_eq!(Caller::of(Role::Candidate), Caller::Root);
    assert_eq!(Caller::of(Role::Service), Caller::Service);
    assert!(peer_facts(Role::Candidate).id == SERVICE.id);
    assert!(peer_facts(Role::Service).id == CANDIDATE.id);
}
