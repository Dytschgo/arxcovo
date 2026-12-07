//! Unit tests for the sealed native installing-owner proof issuer.
#![forbid(unsafe_code)]

use std::{
    fs::{self, File},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Instant,
};

use rustix::fs as rfs;

use super::{
    AttemptKey, EndpointObservationStage, InstalledIssuer,
    child::{
        ChildObservation, ChildSnapshotSource, RegisteredChild, ThreadSample, parse_cgroup_v2_path,
        parse_thread_status,
    },
    endpoints::{
        EndpointObserver, GUEST_SOCKET_NAME, KernelEndpointObserver, PinnedStream, QMP_SOCKET_NAME,
        SocketPeerInfo, pin_connected_stream,
    },
    parse_proc_stat,
    scope::{ENROLLMENT_LEN, EnrolledRecord, ScopeObserver, birth_id, decode_enrollment},
};
use crate::vm::{
    Id,
    linux_test_admission::{
        Binding, ChildCustody, Cpus, Owner, Refusal, Result,
        owner_custody::{Credentials, ScopeIdentity},
        tests::make_binding,
    },
    paths::FileIdentity,
};

struct MockState {
    enrolled: EnrolledRecord,
    live: ScopeIdentity,
    revoked: bool,
    runtime_dir: File,
    runtime_identity: FileIdentity,
    child_obs: ChildObservation,
    child_live: bool,
    peer_override: Option<(SocketPeerInfo, SocketPeerInfo)>,
}

struct MockEnv(Arc<Mutex<MockState>>);

impl ScopeObserver for MockEnv {
    fn read_enrollment(&self) -> Result<EnrolledRecord> {
        let s = self.0.lock().unwrap();
        (!s.revoked).then_some(s.enrolled).ok_or(Refusal::Binding)
    }

    fn observe_live_scope(&self, _: &EnrolledRecord) -> Result<ScopeIdentity> {
        let s = self.0.lock().unwrap();
        (!s.revoked).then_some(s.live).ok_or(Refusal::Binding)
    }

    fn runtime_directory(&self) -> Result<(File, FileIdentity)> {
        let s = self.0.lock().unwrap();
        Ok((
            s.runtime_dir.try_clone().map_err(|_| Refusal::Binding)?,
            s.runtime_identity,
        ))
    }

    fn procfs(&self) -> Result<File> {
        File::open("/proc").map_err(|_| Refusal::Binding)
    }
}

impl ChildSnapshotSource for MockEnv {
    fn observe(&self, _: &RegisteredChild, _: &ScopeIdentity) -> Result<ChildObservation> {
        Ok(self.0.lock().unwrap().child_obs.clone())
    }
    fn is_live(&self, _: &RegisteredChild) -> Result<bool> {
        Ok(self.0.lock().unwrap().child_live)
    }
}

impl EndpointObserver for MockEnv {
    fn verify_pre_exec(&self, dir: &File, expected: FileIdentity, owner: Owner) -> Result<()> {
        KernelEndpointObserver.verify_pre_exec(dir, expected, owner)
    }
    fn observe_connected_stream(
        &self,
        dir: &File,
        pinned: &PinnedStream,
        owner: Owner,
    ) -> Result<SocketPeerInfo> {
        if let Some((mon, guest)) = self.0.lock().unwrap().peer_override {
            let pick = if pinned.expected_name == QMP_SOCKET_NAME {
                mon
            } else {
                guest
            };
            return Ok(pick);
        }
        KernelEndpointObserver.observe_connected_stream(dir, pinned, owner)
    }
}

fn encode_enrollment(r: &EnrolledRecord) -> Vec<u8> {
    let s = r.scope;
    let mut out = Vec::with_capacity(ENROLLMENT_LEN);
    out.extend_from_slice(b"ARXENRL1");
    for v in [1u32, s.owner.uid, s.owner.primary_gid] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for id in [
        s.owner.peer,
        s.owner.session,
        s.enrollment,
        s.issuer_epoch,
        s.service.id,
        s.service.process,
    ] {
        out.extend_from_slice(&id);
    }
    out.extend_from_slice(&s.service.image.volume.to_le_bytes());
    for id in [s.service.image.file, s.actor.id, s.actor.process] {
        out.extend_from_slice(&id);
    }
    out.extend_from_slice(&s.actor.image.volume.to_le_bytes());
    for id in [
        s.actor.image.file,
        s.boot,
        s.pid_namespace,
        s.user_namespace,
        s.cgroup_namespace,
        s.mount_namespace,
    ] {
        out.extend_from_slice(&id);
    }
    out.extend_from_slice(&s.policy_generation.to_le_bytes());
    out.extend_from_slice(&s.workload_policy);
    out.extend_from_slice(&s.writer_epoch);
    for v in [r.service_pid, r.actor_pid] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&r.service_start_ticks.to_le_bytes());
    out.extend_from_slice(&r.actor_start_ticks.to_le_bytes());
    for v in [r.service_uid, r.service_gid] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    assert_eq!(out.len(), ENROLLMENT_LEN);
    out
}

struct Fixture {
    _temp: tempfile::TempDir,
    runtime_path: PathBuf,
    binding: Binding,
    state: Arc<Mutex<MockState>>,
    issuer: InstalledIssuer,
    child_pid: u32,
    child_birth: Id,
}

fn sample_child_obs(
    binding: &Binding,
    scope: &ScopeIdentity,
    pid: u32,
    start_ticks: u64,
    exe: FileIdentity,
) -> ChildObservation {
    ChildObservation {
        pid,
        parent_pid: 4200,
        start_ticks,
        live_before: true,
        live_after: true,
        executable: exe,
        cgroup_path: "/arxcovo.slice/test-leaf".to_owned(),
        threads_stable: true,
        threads: vec![ThreadSample {
            tid: pid,
            policy: 0,
            credentials: Credentials {
                uids: [binding.owner.uid; 4],
                gids: [binding.owner.primary_gid; 4],
                masks: [0; 5],
                no_new_privs: 1,
                groups: 0,
            },
            allowed_cpus: binding.peak.cpus.clone(),
            pid_namespace: scope.pid_namespace,
            user_namespace: scope.user_namespace,
            cgroup_namespace: scope.cgroup_namespace,
            mount_namespace: scope.mount_namespace,
        }],
        kvm_api: 12,
        kvm_birth: birth_id(pid, start_ticks),
        workload_policy: scope.workload_policy,
        policy_generation: scope.policy_generation,
    }
}

impl Fixture {
    fn new(use_current_uid: bool) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let runtime_path = temp.path().join("runtime");
        fs::create_dir(&runtime_path).unwrap();
        fs::set_permissions(&runtime_path, fs::Permissions::from_mode(0o700)).unwrap();
        let runtime_dir = File::open(&runtime_path).unwrap();
        let st = rfs::fstat(&runtime_dir).unwrap();
        let runtime_identity = FileIdentity {
            volume: st.st_dev,
            file: u128::from(st.st_ino).to_le_bytes(),
        };
        let mut binding = make_binding(Instant::now());
        if use_current_uid {
            let (uid, gid) = (
                rustix::process::getuid().as_raw(),
                rustix::process::getgid().as_raw(),
            );
            if uid >= 1000 && gid >= 1 {
                (binding.owner.uid, binding.owner.primary_gid) = (uid, gid);
            }
        }
        let mut scope = binding.owner_scope.identity();
        (scope.owner, scope.service.process, scope.actor.process) =
            (binding.owner, birth_id(4100, 1001), birth_id(4200, 2002));
        let enrolled = EnrolledRecord {
            scope,
            service_pid: 4100,
            actor_pid: 4200,
            service_start_ticks: 1001,
            actor_start_ticks: 2002,
            service_uid: 999,
            service_gid: 999,
        };
        let child_pid = u32::try_from(rustix::process::getpid().as_raw_nonzero().get()).unwrap();
        let (start_ticks, child_birth) = (9009, birth_id(child_pid, 9009));
        let exe = FileIdentity {
            volume: 7,
            file: [0x55; 16],
        };
        let key = AttemptKey::from_subject(binding.subject);
        let state = Arc::new(Mutex::new(MockState {
            enrolled,
            live: scope,
            revoked: false,
            runtime_dir,
            runtime_identity,
            child_obs: sample_child_obs(&binding, &scope, child_pid, start_ticks, exe),
            child_live: true,
            peer_override: None,
        }));
        let issuer = InstalledIssuer::from_parts(
            Box::new(MockEnv(Arc::clone(&state))),
            Box::new(MockEnv(Arc::clone(&state))),
            Box::new(MockEnv(Arc::clone(&state))),
        );
        binding.owner_scope = issuer.scope().unwrap();
        issuer.registry.lock().unwrap().children.insert(
            key,
            RegisteredChild {
                key,
                subject: binding.subject,
                identity: child_birth,
                pid: child_pid,
                parent_pid: 4200,
                start_ticks,
                leaf: binding.hierarchy.scopes().last().unwrap().directory,
                expected_exe: exe,
                expected_cgroup_path: "/arxcovo.slice/test-leaf".to_owned(),
                kvm_api: 12,
                workload_policy: scope.workload_policy,
                policy_generation: scope.policy_generation,
                allowed_cpus: binding.peak.cpus.clone(),
                handle: None,
            },
        );
        Self {
            _temp: temp,
            runtime_path,
            binding,
            state,
            issuer,
            child_pid,
            child_birth,
        }
    }
}

#[test]
fn open_installed_refuses_untrusted_owner_socketpair_seed() {
    let (left, _right) = UnixStream::pair().unwrap();
    assert_eq!(
        InstalledIssuer::open_installed(&left).err(),
        Some(Refusal::Binding)
    );
}

#[test]
fn production_parsers_validate_enrollment_proc_stat_status_and_cgroup() {
    let fixture = Fixture::new(false);
    let enrolled = fixture.state.lock().unwrap().enrolled;
    let mut bytes = encode_enrollment(&enrolled);
    assert_eq!(decode_enrollment(&bytes), Ok(enrolled));
    bytes[0] = b'X';
    assert_eq!(decode_enrollment(&bytes), Err(Refusal::Binding));
    let mut same = enrolled;
    same.actor_pid = same.service_pid;
    assert_eq!(
        decode_enrollment(&encode_enrollment(&same)),
        Err(Refusal::Binding)
    );

    let mut fields = vec!["0"; 40];
    (fields[0], fields[1], fields[19], fields[38]) = ("S", "4200", "9009", "0");
    let stat_line = format!("1234 (qemu-system) {}", fields.join(" "));
    assert_eq!(parse_proc_stat(&stat_line), Ok((4200, 9009, 0)));
    assert!(parse_proc_stat(&stat_line.replace(") S ", ") Z ")).is_err());

    let status = "Uid:\t1000\t1000\t1000\t1000\nGid:\t1001\t1001\t1001\t1001\nGroups:\t\nNoNewPrivs:\t1\nCapInh:\t0\nCapPrm:\t0\nCapEff:\t0\nCapBnd:\t0\nCapAmb:\t0\nCpus_allowed_list:\t0-1\n";
    let (creds, cpus) = parse_thread_status(status).unwrap();
    assert!(creds.check(1000, 1001).is_ok() && cpus == Cpus::parse(b"0-1").unwrap());
    let bad_cap = parse_thread_status(&status.replace("CapBnd:\t0", "CapBnd:\t1"))
        .unwrap()
        .0;
    assert!(bad_cap.check(1000, 1001).is_err());
    assert_eq!(
        parse_cgroup_v2_path("0::/arxcovo.slice/leaf\n").unwrap(),
        "/arxcovo.slice/leaf"
    );
    assert!(parse_cgroup_v2_path("1:cpu:/legacy\n0::/arxcovo.slice/leaf\n").is_err());
}

#[test]
fn scope_rejects_drift_equal_service_actor_owner_shell_and_revocation() {
    let fixture = Fixture::new(false);
    assert!(fixture.issuer.scope().is_ok());
    for mutate in [
        (|s| s.actor.image.file = [0xee; 16]) as fn(&mut ScopeIdentity),
        |s| s.service.id = s.actor.id,
        |s| s.service.process = s.actor.process,
        |s| s.boot = [0xab; 16],
        |s| s.pid_namespace = [0xac; 16],
        |s| s.mount_namespace = [0xad; 16],
        |s| s.writer_epoch = [0xae; 16],
        |s| s.enrollment = [0xaf; 16],
        |s| s.policy_generation += 1,
    ] {
        let orig = fixture.state.lock().unwrap().live;
        mutate(&mut fixture.state.lock().unwrap().live);
        assert_eq!(fixture.issuer.scope().err(), Some(Refusal::Binding));
        fixture.state.lock().unwrap().live = orig;
    }
    fixture.state.lock().unwrap().revoked = true;
    assert_eq!(fixture.issuer.scope().err(), Some(Refusal::Binding));
}

#[test]
fn child_proof_rejects_every_credential_scheduler_affinity_and_liveness_fault() {
    let fixture = Fixture::new(false);
    let key = AttemptKey::from_subject(fixture.binding.subject);
    assert!(fixture.issuer.child(&fixture.binding, key).is_ok());
    let check = |f: &dyn Fn(&mut ChildObservation)| {
        let orig = fixture.state.lock().unwrap().child_obs.clone();
        f(&mut fixture.state.lock().unwrap().child_obs);
        assert_eq!(
            fixture.issuer.child(&fixture.binding, key).err(),
            Some(Refusal::Child)
        );
        fixture.state.lock().unwrap().child_obs = orig;
    };
    let faults: [&dyn Fn(&mut ChildObservation); 15] = [
        &|o| o.start_ticks += 1,
        &|o| o.pid += 1,
        &|o| o.live_before = false,
        &|o| o.live_after = false,
        &|o| o.threads_stable = false,
        &|o| o.threads.clear(),
        &|o| o.threads[0].policy = 1,
        &|o| o.threads[0].credentials.no_new_privs = 0,
        &|o| o.threads[0].credentials.groups = 1,
        &|o| o.threads[0].allowed_cpus = Cpus::parse(b"0-7").unwrap(),
        &|o| o.kvm_api = 11,
        &|o| o.kvm_birth = [0x99; 16],
        &|o| o.workload_policy = [0x11; 32],
        &|o| o.policy_generation += 1,
        &|o| o.cgroup_path = "/other.slice/leaf".to_owned(),
    ];
    faults.into_iter().for_each(&check);
    for slot in 0..4 {
        check(&|o| o.threads[0].credentials.uids[slot] = 0);
        check(&|o| o.threads[0].credentials.gids[slot] = 0);
    }
    (0..5).for_each(|cap| check(&|o| o.threads[0].credentials.masks[cap] = 1));
}

#[test]
fn endpoints_verify_genuine_unix_peers_and_reject_swaps_aliens_and_rebinds() {
    let f = Fixture::new(true);
    let key = AttemptKey::from_subject(f.binding.subject);
    if f.binding.owner.uid != rustix::process::getuid().as_raw()
        || f.binding.owner.primary_gid != rustix::process::getgid().as_raw()
    {
        return;
    }
    let pre = EndpointObservationStage::PreExec;
    let conn = EndpointObservationStage::Connected;
    assert!(f.issuer.endpoints(&f.binding, pre, key).is_ok());

    let qmp_path = f.runtime_path.join(QMP_SOCKET_NAME);
    let guest_path = f.runtime_path.join(GUEST_SOCKET_NAME);
    let qmp_listener = UnixListener::bind(&qmp_path).unwrap();
    assert_eq!(
        f.issuer.endpoints(&f.binding, pre, key).err(),
        Some(Refusal::Network)
    );
    let guest_listener = UnixListener::bind(&guest_path).unwrap();
    let derived = f
        .issuer
        .connect_registered_endpoints(&f.binding, key, &f.runtime_path)
        .unwrap();
    let (_qmp_acc, _guest_acc) = (
        qmp_listener.accept().unwrap(),
        guest_listener.accept().unwrap(),
    );

    assert_eq!(
        f.issuer
            .connect_registered_endpoints(&f.binding, key, &f.runtime_path)
            .err(),
        Some(Refusal::Network)
    );
    assert!(f.issuer.endpoints(&f.binding, conn, key).is_ok());
    assert_ne!(derived.monitor, derived.guest);

    let (pair_a, _pair_b) = UnixStream::pair().unwrap();
    let dir = File::open(&f.runtime_path).unwrap();
    assert_eq!(
        pin_connected_stream(&dir, pair_a, QMP_SOCKET_NAME, f.binding.owner).err(),
        Some(Refusal::Network)
    );

    let base_peers = {
        let g = f.issuer.registry.lock().unwrap();
        let c = g.endpoints.get(&key).unwrap();
        let mk = |p: &PinnedStream| SocketPeerInfo {
            pid: f.child_pid,
            uid: f.binding.owner.uid,
            gid: f.binding.owner.primary_gid,
            local_inode: p.local_inode,
            listener_inode: p.listener_inode,
            named_role_match: true,
        };
        (
            mk(c.monitor.as_ref().unwrap()),
            mk(c.guest.as_ref().unwrap()),
        )
    };
    verify_connected_faults(&f, key, &qmp_path, qmp_listener, base_peers);
}

fn verify_connected_faults(
    fixture: &Fixture,
    key: AttemptKey,
    qmp_path: &Path,
    qmp_listener: UnixListener,
    base: (SocketPeerInfo, SocketPeerInfo),
) {
    let err = || {
        assert_eq!(
            fixture
                .issuer
                .endpoints(&fixture.binding, EndpointObservationStage::Connected, key)
                .err(),
            Some(Refusal::Network)
        );
    };
    for bad in [
        (
            base.0,
            SocketPeerInfo {
                pid: base.1.pid + 1,
                ..base.1
            },
        ),
        (
            base.0,
            SocketPeerInfo {
                local_inode: base.0.local_inode,
                ..base.1
            },
        ),
    ] {
        fixture.state.lock().unwrap().peer_override = Some(bad);
        err();
    }
    fixture.state.lock().unwrap().peer_override = None;
    drop(qmp_listener);
    fs::remove_file(qmp_path).unwrap();
    let _recreated = UnixListener::bind(qmp_path).unwrap();
    err();
    fixture
        .issuer
        .registry
        .lock()
        .unwrap()
        .endpoints
        .get_mut(&key)
        .unwrap()
        .guest = None;
    err();
    fixture.state.lock().unwrap().child_live = false;
    err();
    assert_eq!(
        super::ChildToken::new(fixture.child_birth, key).identity(),
        fixture.child_birth
    );
}
