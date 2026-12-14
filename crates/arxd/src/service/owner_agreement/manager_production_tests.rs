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
    invocations: Vec<Id>,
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
    fn owner(&mut self, _: Ns) -> Observation<String> {
        self.calls += 1;
        Ok(if self.owners.is_empty() {
            OWNER.to_owned()
        } else {
            self.owners.remove(0)
        })
    }
    fn property(
        &mut self,
        owner: &str,
        object: &str,
        _: &str,
        name: &str,
        _: Ns,
    ) -> Observation<Vec<u8>> {
        self.calls += 1;
        require(owner == OWNER && self.fail != Some(name))?;
        assert!(object.starts_with("/org/freedesktop/systemd1/unit/"));
        self.properties.get(name).cloned().ok_or(Missing)
    }
    fn quiet(&mut self, _: Ns) -> Observation<()> {
        Ok(())
    }
}

impl Invocation<Task> for Fake {
    fn invocation(&mut self, owner: &str, _: &UnitFacts<'_>, _: &Task, _: Ns) -> Observation<Id> {
        self.calls += 1;
        require(owner == OWNER && self.fail != Some("GetUnitByPIDFD"))?;
        Ok(if self.invocations.is_empty() {
            INVOCATION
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

fn status(nnp: bool, caps: u64) -> Vec<u8> {
    format!(
        "Name:\tx\nCapInh:\t{caps:016x}\nCapPrm:\t{caps:016x}\nCapEff:\t{caps:016x}\n\
         CapBnd:\t{caps:016x}\nCapAmb:\t{caps:016x}\nNoNewPrivs:\t{}\n",
        u8::from(nnp)
    )
    .into_bytes()
}

fn disk(nnp: bool, caps: u64) -> FakeDisk {
    let disk = FakeDisk::release();
    disk.0.borrow_mut().status.insert(PID, status(nnp, caps));
    disk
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
            &mut rig(Role::Candidate, fake, disk(true, 0)),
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
    let mut m = rig(Role::Candidate, good(Role::Candidate), disk(true, 0));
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
                &mut rig(Role::Candidate, fake, disk(true, 0)),
                Role::Candidate
            )
            .is_err()
        );
    }
    // Live task facts: NNP and all five capability sets empty.
    for disk in [disk(false, 0), disk(true, 1)] {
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
    let disk = disk(true, 0);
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
    fake.invocations = vec![INVOCATION, [0x43; 16]];
    assert!(observe(&mut rig(Role::Service, fake, disk(true, 0)), Role::Service).is_err());

    // A second sample of the same peer with a new invocation.
    let mut rig1 = rig(Role::Service, good(Role::Service), disk(true, 0));
    assert!(observe(&mut rig1, Role::Service).is_ok());
    let next = [0x44; 16];
    let fake = rig1.systemd.as_mut().unwrap();
    fake.invocations = vec![next, next];
    fake.properties
        .insert("InvocationID", wire::variant_id(next));
    assert!(observe(&mut rig1, Role::Service).is_err());
    // A different original peer may carry another invocation.
    rig1.systemd.as_mut().unwrap().invocations = vec![next, next];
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
    assert!(rig3.watch().reexec() && rig3.watch().changed());
    // Also when it changes after the first owner check of a sample.
    let mut fake = good(Role::Service);
    fake.owners = vec![OWNER.to_owned(), ":1.99".to_owned()];
    let mut rig4 = rig(Role::Service, fake, disk(true, 0));
    assert!(observe(&mut rig4, Role::Service).is_err());
    assert!(rig4.watch().reexec());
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
    assert!(lookup.contains("\nNoNewPrivileges=yes\n"));
    let rights = String::from_utf8(owner_plan::DROPIN.to_vec()).unwrap();
    assert!(rights.contains("NoNewPrivileges=yes"));
    assert_eq!(CANDIDATE.drop_ins.len(), 1);
    assert!(SERVICE.drop_ins.is_empty());
    assert_ne!(CANDIDATE.definition(), SERVICE.definition());
    assert!(String::from_utf8_lossy(LOOKUP_SYSUSERS).contains("u! arx-lookup"));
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
    ] {
        assert!(
            lookup_identity(passwd.as_bytes(), group.as_bytes()).is_err(),
            "{passwd:?} {group:?}"
        );
    }
}

#[test]
fn proc_status_facts_need_each_key_once() {
    assert_eq!(status_facts(&status(true, 0)).unwrap(), (true, [0; 5]));
    assert_eq!(
        status_facts(&status(false, 0x1c1)).unwrap(),
        (false, [0x1c1; 5])
    );
    let good = String::from_utf8(status(true, 0)).unwrap();
    for bad in [
        good.replace("CapAmb:\t0000000000000000\n", ""),
        good.replace("NoNewPrivs:\t1\n", ""),
        good.replace("NoNewPrivs:\t1", "NoNewPrivs:\t2"),
        good.replace("CapEff:\t0000000000000000", "CapEff:\t000000000000000"),
        format!("{good}CapPrm:\t0000000000000000\n"),
        format!("{good}NoNewPrivs:\t1\n"),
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
