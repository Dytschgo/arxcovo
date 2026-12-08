//! Unit tests for the sealed native installing-owner proof issuer.
#![forbid(unsafe_code)]

use std::{
    ffi::CString,
    fs::{self, File},
    io::ErrorKind,
    os::{
        fd::AsFd,
        unix::{
            fs::PermissionsExt,
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rustix::fs as rfs;
use rustix::process::{getgid, getuid};
use tempfile::TempDir;

use super::{
    AttemptKey, EndpointObservationStage, InstalledIssuer, SpawnPolicy, child as ch,
    endpoints::{self as ep, EndpointObserver as _},
    parse_proc_stat,
    scope::{self as sc, ScopeObserver as _},
};
use crate::vm::{
    Id,
    linux_cgroup_spawn::{Access, RemapEntry, RemapPlan, SpawnOutcome, WaitOutcome, native as cgn},
    linux_test_admission::{
        Binding, Cpus, Owner, Refusal, Result,
        owner_custody::{Credentials, ScopeIdentity},
        tests::make_binding,
    },
    paths::FileIdentity,
};

struct MockState {
    enrolled: sc::EnrolledRecord,
    live: ScopeIdentity,
    rt: (File, FileIdentity, u64, PathBuf),
    obs: ch::ChildObservation,
    live_child: bool,
}
type State = Arc<Mutex<MockState>>;
struct MockEnv(State);
impl sc::ScopeObserver for MockEnv {
    fn read_enrollment(&self) -> Result<sc::EnrolledRecord> {
        Ok(self.0.lock().unwrap().enrolled)
    }
    fn observe_live_scope(&self, _: &sc::EnrolledRecord) -> Result<ScopeIdentity> {
        Ok(self.0.lock().unwrap().live)
    }
    fn runtime_directory(&self) -> Result<sc::PinnedRuntimeDir> {
        let s = self.0.lock().unwrap();
        let dir = s.rt.0.try_clone().map_err(|_| Refusal::Binding)?;
        Ok(sc::PinnedRuntimeDir {
            dir,
            identity: s.rt.1,
            mount_id: s.rt.2,
            path: s.rt.3.clone(),
        })
    }
    fn procfs(&self) -> Result<File> {
        File::open("/proc").map_err(|_| Refusal::Binding)
    }
}
impl ch::ChildSnapshotSource for MockEnv {
    fn observe(&self, _: &ch::RegisteredChild, _: &ScopeIdentity) -> Result<ch::ChildObservation> {
        Ok(self.0.lock().unwrap().obs.clone())
    }
    fn is_live(&self, _: &ch::RegisteredChild) -> Result<bool> {
        Ok(self.0.lock().unwrap().live_child)
    }
}
impl ep::EndpointObserver for MockEnv {
    fn verify_pre_exec(&self, rt: &sc::PinnedRuntimeDir, o: Owner) -> Result<()> {
        ep::KernelEndpointObserver.verify_pre_exec(rt, o)
    }
    fn observe_connected_stream(
        &self,
        rt: &sc::PinnedRuntimeDir,
        p: &ep::PinnedStream,
        o: Owner,
    ) -> Result<ep::SocketPeerInfo> {
        ep::KernelEndpointObserver.observe_connected_stream(rt, p, o)
    }
}
struct TestAuth(Arc<Mutex<Option<sc::LiveAuthorityGrant>>>);
impl sc::LiveAuthoritySource for TestAuth {
    fn current_grant(&self) -> Result<sc::LiveAuthorityGrant> {
        self.0.lock().unwrap().ok_or(Refusal::Binding)
    }
}

fn encode_enrollment(r: &sc::EnrolledRecord) -> Vec<u8> {
    let (s, mut out) = (r.scope, b"ARXENRL1".to_vec());
    let u4 =
        |o: &mut Vec<u8>, a: &[u32]| a.iter().for_each(|v| o.extend_from_slice(&v.to_le_bytes()));
    let u8_ =
        |o: &mut Vec<u8>, a: &[u64]| a.iter().for_each(|v| o.extend_from_slice(&v.to_le_bytes()));
    let ids = |o: &mut Vec<u8>, a: &[Id]| a.iter().for_each(|v| o.extend_from_slice(v));
    u4(&mut out, &[1, s.owner.uid, s.owner.primary_gid]);
    ids(
        &mut out,
        &[s.owner.peer, s.owner.session, s.enrollment, s.issuer_epoch],
    );
    for i in [s.service, s.actor] {
        ids(&mut out, &[i.id, i.process]);
        u8_(&mut out, &[i.image.volume]);
        ids(&mut out, &[i.image.file]);
    }
    let ns = [
        s.boot,
        s.pid_namespace,
        s.user_namespace,
        s.cgroup_namespace,
        s.mount_namespace,
    ];
    ids(&mut out, &ns);
    u8_(&mut out, &[s.policy_generation]);
    out.extend_from_slice(&s.workload_policy);
    ids(&mut out, &[s.writer_epoch]);
    u4(&mut out, &[r.pids.0, r.pids.1]);
    u8_(&mut out, &[r.starts.0, r.starts.1]);
    u4(&mut out, &[r.service_ids.0, r.service_ids.1]);
    assert_eq!(out.len(), sc::ENROLLMENT_LEN);
    out
}
fn spawn_sleep(attempt: Id) -> cgn::Child {
    let bin = ["/bin/sleep", "/usr/bin/sleep"];
    let bin = *bin.iter().find(|bin| Path::new(bin).exists()).unwrap();
    // RemapPlan requires explicit stdio; /dev/null keeps the helper's output out of the test.
    let null = |w: bool| File::options().read(!w).write(w).open("/dev/null").unwrap();
    let e = |destination, access| RemapEntry {
        destination,
        access,
    };
    let ents = [e(0, Access::Read), e(1, Access::Write), e(2, Access::Write)];
    let (exe, plan) = (File::open(bin).unwrap(), RemapPlan::new(&ents).unwrap());
    let argv = vec![CString::new(bin).unwrap(), CString::new("30").unwrap()];
    let (input, output) = (null(false), null(true));
    let fds = [input.as_fd(), output.as_fd(), output.as_fd()];
    let exec = cgn::PreparedExec::new(exe.as_fd(), argv, Vec::new(), &plan, &fds).unwrap();
    let SpawnOutcome::Created(c) = cgn::spawn_pidfd_only(&exec, attempt) else {
        panic!("spawn")
    };
    // The clone returns before the child's execveat: wait until /proc shows the held image.
    let want = fid(&rfs::fstat(&exe).unwrap());
    let link = format!("/proc/{}/exe", c.pid().as_raw_nonzero());
    while rfs::stat(link.as_str()).map(|st| fid(&st)) != Ok(want) {
        std::thread::sleep(Duration::from_millis(1));
    }
    c
}
fn terminate(mut c: cgn::Child) {
    let _ = rustix::process::pidfd_send_signal(c.pidfd(), rustix::process::Signal::KILL);
    let _ = c.wait(Instant::now() + Duration::from_secs(2));
}
fn chmod(p: &Path, m: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
}
fn fid(st: &rfs::Stat) -> FileIdentity {
    FileIdentity {
        volume: st.st_dev,
        file: u128::from(st.st_ino).to_le_bytes(),
    }
}
fn my_pid() -> u32 {
    u32::try_from(rustix::process::getpid().as_raw_nonzero().get()).unwrap()
}
fn open_rt_pin(path: &Path) -> (File, FileIdentity, u64) {
    let d = File::open(path).unwrap();
    let stx = crate::unix_ffi::storage::statx(d.as_fd(), libc::STATX_MNT_ID_UNIQUE).unwrap();
    let id = fid(&rfs::fstat(&d).unwrap());
    (d, id, stx.stx_mnt_id)
}
fn proc_meta(pid: u32) -> (u64, FileIdentity, [Id; 4], Id) {
    let p = PathBuf::from(format!("/proc/{pid}"));
    let (_, start, _) = parse_proc_stat(&fs::read_to_string(p.join("stat")).unwrap()).unwrap();
    let ns = |n| u128::from(rfs::stat(p.join("ns").join(n)).unwrap().st_ino).to_le_bytes();
    let mut boot = [0; 16];
    let txt = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    hex::decode_to_slice(txt.trim().replace('-', ""), &mut boot).unwrap();
    let exe = fid(&rfs::stat(p.join("exe")).unwrap());
    (
        start,
        exe,
        [ns("pid"), ns("user"), ns("cgroup"), ns("mnt")],
        boot,
    )
}

type Fx = (TempDir, PathBuf, Binding, State, InstalledIssuer, u32);
fn make_obs(
    binding: &Binding,
    s: &ScopeIdentity,
    pid: u32,
    ticks: u64,
    exe: FileIdentity,
    cg: String,
) -> ch::ChildObservation {
    let birth = sc::birth_id(pid, ticks);
    let credentials = Credentials {
        uids: [binding.owner.uid; 4],
        gids: [binding.owner.primary_gid; 4],
        masks: [0; 5],
        no_new_privs: 1,
        groups: 0,
    };
    let nss = [
        s.pid_namespace,
        s.user_namespace,
        s.cgroup_namespace,
        s.mount_namespace,
    ];
    let independent = ch::IndependentChildEvidence {
        earliest_leaf: binding.hierarchy.scopes().last().unwrap().directory,
        boot_operation: binding.subject.operation,
        kvm_api: 12,
        kvm_birth: birth,
        workload_policy: s.workload_policy,
        policy_generation: s.policy_generation,
    };
    let thr = ch::ThreadSample {
        tid: pid,
        policy: 0,
        credentials,
        allowed_cpus: binding.peak.cpus.clone(),
        nss,
    };
    ch::ChildObservation {
        pid,
        parent_pid: 4200,
        start_ticks: ticks,
        live_before: true,
        live_after: true,
        executable: exe,
        cgroup_path: cg,
        threads_stable: true,
        threads: vec![thr],
        independent,
    }
}
fn fixture(use_cur: bool) -> Fx {
    let temp = tempfile::tempdir().unwrap();
    let rt_path = temp.path().join("runtime");
    fs::create_dir(&rt_path).unwrap();
    chmod(&rt_path, 0o700);
    let (rt_dir, rt_id, rt_mnt) = open_rt_pin(&rt_path);
    let mut binding = make_binding(Instant::now());
    if use_cur {
        let (u, g) = (getuid().as_raw(), getgid().as_raw());
        if u >= 1000 && g >= 1 {
            (binding.owner.uid, binding.owner.primary_gid) = (u, g);
        }
    }
    let mut s = binding.owner_scope.identity();
    s.owner = binding.owner;
    (s.service.process, s.actor.process) = (sc::birth_id(4100, 1001), sc::birth_id(4200, 2002));
    let enrolled = sc::EnrolledRecord {
        scope: s,
        pids: (4100, 4200),
        starts: (1001, 2002),
        service_ids: (999, 999),
    };
    let (pid, ticks) = (my_pid(), 9009);
    let exe = FileIdentity {
        volume: 7,
        file: [0x55; 16],
    };
    let cg = "/arxcovo.slice/test-leaf".to_owned();
    let obs = make_obs(&binding, &s, pid, ticks, exe, cg.clone());
    let rt = (rt_dir, rt_id, rt_mnt, rt_path.clone());
    let state = Arc::new(Mutex::new(MockState {
        enrolled,
        live: s,
        rt,
        obs,
        live_child: true,
    }));
    let mk = || Box::new(MockEnv(Arc::clone(&state)));
    let issuer = InstalledIssuer::from_parts(mk(), mk(), mk());
    binding.owner_scope = issuer.scope().unwrap();
    let key = AttemptKey::from_subject(binding.subject);
    let reg = ch::RegisteredChild {
        key,
        subject: binding.subject,
        identity: sc::birth_id(pid, ticks),
        pid,
        parent_pid: 4200,
        start_ticks: ticks,
        leaf: binding.hierarchy.scopes().last().unwrap().directory,
        origin: ([0; 16], [0; 16], 0, [0; 16]),
        expected_exe: exe,
        expected_cgroup_path: cg,
        allowed_cpus: binding.peak.cpus.clone(),
        handle: None,
    };
    issuer.registry.lock().unwrap().children.insert(key, reg);
    (temp, rt_path, binding, state, issuer, pid)
}

#[test]
fn host_ns_opens_numeric_proc_dir_without_weakening_nofollow() {
    let procfs = File::open("/proc").unwrap();
    let ns = |n: &str| {
        let st = rfs::stat(Path::new("/proc/self/ns").join(n)).unwrap();
        u128::from(st.st_ino).to_le_bytes()
    };
    assert_eq!(sc::host_ns(&procfs), Ok((ns("mnt"), ns("user"))));
    // `/proc/self` is a symlink: an `O_NOFOLLOW` directory open must keep refusing it. Linux
    // checks `O_DIRECTORY` against the unfollowed symlink inode, so this refusal is `ENOTDIR`.
    let base = rfs::OFlags::RDONLY | rfs::OFlags::NOFOLLOW | rfs::OFlags::CLOEXEC;
    let dir = base | rfs::OFlags::DIRECTORY;
    let dir_open = rfs::openat(&procfs, "self", dir, rfs::Mode::empty());
    assert_eq!(dir_open.err(), Some(rustix::io::Errno::NOTDIR));
    // Without `O_DIRECTORY`, `O_NOFOLLOW` on the trailing symlink refuses with `ELOOP`.
    let plain_open = rfs::openat(&procfs, "self", base, rfs::Mode::empty());
    assert_eq!(plain_open.err(), Some(rustix::io::Errno::LOOP));
}

#[test]
fn open_installed_refuses_untrusted_seed_and_kernel_scope_detects_revocation() {
    let (svc_peer, remote_peer) = UnixStream::pair().unwrap();
    let (auth_peer, _auth_remote) = UnixStream::pair().unwrap();
    // The request channel cannot double as the dedicated authority socket.
    let shared = InstalledIssuer::open_installed(&svc_peer, &svc_peer);
    assert_eq!(shared.err(), Some(Refusal::Binding));
    let bad_open = InstalledIssuer::open_installed(&svc_peer, &auth_peer);
    assert_eq!(bad_open.err(), Some(Refusal::Binding));
    let temp = tempfile::tempdir().unwrap();
    let inst = temp.path().join("installed");
    let rt = inst.join("runtime");
    fs::create_dir_all(&rt).unwrap();
    for (p, m) in [(temp.path(), 0o755), (&inst, 0o755), (&rt, 0o700)] {
        chmod(p, m);
    }
    let helper = spawn_sleep([0x41; 16]);
    let svc_pid = my_pid();
    let act_pid = u32::try_from(helper.pid().as_raw_nonzero().get()).unwrap();
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let ((s_st, s_exe, s_ns, boot), (a_st, a_exe, _, _)) = (proc_meta(svc_pid), proc_meta(act_pid));
    let mut s = make_binding(Instant::now()).owner_scope.identity();
    (s.owner.uid, s.owner.primary_gid, s.boot) = (uid, gid, boot);
    (s.pid_namespace, s.user_namespace) = (s_ns[0], s_ns[1]);
    (s.cgroup_namespace, s.mount_namespace) = (s_ns[2], s_ns[3]);
    (s.service.process, s.service.image) = (sc::birth_id(svc_pid, s_st), s_exe);
    (s.actor.process, s.actor.image) = (sc::birth_id(act_pid, a_st), a_exe);
    let en = sc::EnrolledRecord {
        scope: s,
        pids: (svc_pid, act_pid),
        starts: (s_st, a_st),
        service_ids: (uid, gid),
    };
    let (raw, ep_f) = (encode_enrollment(&en), inst.join(sc::ENROLLMENT_FILE));
    fs::write(&ep_f, &raw).unwrap();
    chmod(&ep_f, 0o400);
    let bf = File::open(temp.path()).unwrap();
    let base = (&bf, temp.path());
    let open = |a| sc::KernelScopeObserver::open_for_test(base, &["installed"], &svc_peer, a);
    assert!(open(Box::new(sc::UnavailableAuthority)).is_err());
    let grant = sc::LiveAuthorityGrant {
        epochs: (s.enrollment, s.issuer_epoch, s.writer_epoch),
        invocations: (s.service.id, s.actor.id),
        owner_tags: (s.owner.peer, s.owner.session),
        policy_generation: s.policy_generation,
        workload_policy: s.workload_policy,
    };
    let live = Arc::new(Mutex::new(Some(grant)));
    let obs = open(Box::new(TestAuth(Arc::clone(&live)))).unwrap();
    assert_eq!(obs.observe_live_scope(&en), Ok(s));
    live.lock().unwrap().as_mut().unwrap().epochs.2 = [0xfe; 16];
    assert_ne!(obs.observe_live_scope(&en), Ok(s));
    *live.lock().unwrap() = Some(grant);
    let bak = temp.path().join("installed.old");
    fs::rename(&inst, &bak).unwrap();
    fs::create_dir(&inst).unwrap();
    chmod(&inst, 0o755);
    fs::write(&ep_f, &raw).unwrap();
    chmod(&ep_f, 0o400);
    assert_eq!(obs.read_enrollment(), Err(Refusal::Binding));
    assert_eq!(obs.observe_live_scope(&en), Err(Refusal::Binding));
    fs::remove_dir_all(&inst).unwrap();
    fs::rename(&bak, &inst).unwrap();
    assert_eq!(obs.observe_live_scope(&en), Ok(s));
    drop(remote_peer);
    assert_eq!(obs.observe_live_scope(&en), Err(Refusal::Binding));
    terminate(helper);
}

#[test]
fn child_registration_preserves_handle_checks_attempt_and_requires_producers() {
    let (_t, _rt, bnd, state, _iss, _p) = fixture(false);
    let key = AttemptKey::from_subject(bnd.subject);
    let pf = File::open("/proc").unwrap();
    let ks = ch::KernelChildSource::new(pf, Box::new(ch::UnavailableChildProducers));
    let mk = || Box::new(MockEnv(Arc::clone(&state)));
    let prod = InstalledIssuer::from_parts(mk(), Box::new(ks), mk());
    let pol = SpawnPolicy {
        expected_exe: FileIdentity {
            volume: 7,
            file: [0x55; 16],
        },
        expected_cgroup_path: "/arxcovo.slice/test-leaf",
    };
    let (bad, good) = (spawn_sleep([0x99; 16]), spawn_sleep(key.spawn_attempt_id()));
    let bp = bad.pid();
    let (e1, r1) = prod.register_spawned_child(&bnd, bad, pol).err().unwrap();
    assert_eq!((e1, r1.pid()), (Refusal::Child, bp));
    terminate(r1);
    let tok = prod.register_spawned_child(&bnd, good, pol).unwrap();
    assert_eq!(tok.attempt_key(), key);
    let dup = spawn_sleep(key.spawn_attempt_id());
    let dp = dup.pid();
    let (e2, r2) = prod.register_spawned_child(&bnd, dup, pol).err().unwrap();
    assert_eq!((e2, r2.pid()), (Refusal::Child, dp));
    terminate(r2);
    assert_eq!(prod.child(&bnd, key).err(), Some(Refusal::Child));
    let nt = prod.wait_and_retire(key, Instant::now());
    assert_eq!(nt.err(), Some(Refusal::CleanupUnconfirmed));
    {
        let g = prod.registry.lock().unwrap();
        let h = g.children[&key].handle.as_ref().unwrap();
        let _ = rustix::process::pidfd_send_signal(h.pidfd(), rustix::process::Signal::KILL);
        // `wait` is one WNOHANG probe: let the kill land before retiring.
        while sc::pidfd_live(h.pidfd()).unwrap() {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    let dl = Instant::now() + Duration::from_secs(2);
    let rcpt = prod.wait_and_retire(key, dl).unwrap();
    let (rk, _, origin, out) = rcpt.parts();
    assert!(rk == key && matches!(out, WaitOutcome::Killed(_)));
    let s = bnd.owner_scope.identity();
    assert_eq!((origin.0, origin.1), (s.boot, s.actor.id));
}

#[test]
fn parsers_and_child_fault_matrix_reject_all_forgeries() {
    let (_t, _rt, bnd, state, issuer, _p) = fixture(false);
    let en = state.lock().unwrap().enrolled;
    let mut b = encode_enrollment(&en);
    assert_eq!(sc::decode_enrollment(&b), Ok(en));
    b[0] = b'X';
    assert_eq!(sc::decode_enrollment(&b), Err(Refusal::Binding));
    let mut cols = vec!["0"; 40];
    (cols[0], cols[1], cols[19], cols[38]) = ("S", "4200", "9009", "0");
    let stat_s = format!("1234 (qemu) {}", cols.join(" "));
    assert_eq!(parse_proc_stat(&stat_s), Ok((4200, 9009, 0)));
    let st = "Uid:\t1000\t1000\t1000\t1000\nGid:\t1001\t1001\t1001\t1001\nGroups:\t\nNoNewPrivs:\t1\nCapInh:\t0\nCapPrm:\t0\nCapEff:\t0\nCapBnd:\t0\nCapAmb:\t0\nCpus_allowed_list:\t0-1\n";
    let (cr, _) = ch::parse_thread_status(st).unwrap();
    assert!(cr.check(1000, 1001).is_ok());
    let cg = ch::parse_cgroup_v2_path("0::/arxcovo.slice/leaf\n").unwrap();
    assert_eq!(cg, "/arxcovo.slice/leaf");
    let key = AttemptKey::from_subject(bnd.subject);
    assert!(issuer.child(&bnd, key).is_ok());
    let check = |m: &dyn Fn(&mut ch::ChildObservation)| {
        let orig = state.lock().unwrap().obs.clone();
        m(&mut state.lock().unwrap().obs);
        assert_eq!(issuer.child(&bnd, key).err(), Some(Refusal::Child));
        state.lock().unwrap().obs = orig;
    };
    let faults: [&dyn Fn(&mut ch::ChildObservation); 15] = [
        &|o| o.start_ticks += 1,
        &|o| o.live_before = false,
        &|o| o.live_after = false,
        &|o| o.threads_stable = false,
        &|o| o.threads.clear(),
        &|o| o.threads[0].policy = 1,
        &|o| o.threads[0].credentials.no_new_privs = 0,
        &|o| o.threads[0].credentials.groups = 1,
        &|o| o.threads[0].allowed_cpus = Cpus::parse(b"0-7").unwrap(),
        &|o| o.independent.earliest_leaf.file = [0xee; 16],
        &|o| o.independent.boot_operation = [0xee; 16],
        &|o| o.independent.kvm_api = 11,
        &|o| o.independent.kvm_birth = [0x99; 16],
        &|o| o.independent.workload_policy = [0x11; 32],
        &|o| o.cgroup_path = "/other.slice/leaf".to_owned(),
    ];
    faults.into_iter().for_each(&check);
    for i in 0..5 {
        if i < 4 {
            check(&|o| o.threads[0].credentials.uids[i] = 0);
            check(&|o| o.threads[0].credentials.gids[i] = 0);
        }
        check(&|o| o.threads[0].credentials.masks[i] = 1);
    }
}

#[test]
fn endpoints_bind_pinned_dir_prevent_duplicate_connect_and_rebinds() {
    let (temp, rt_path, bnd, _st, issuer, pid) = fixture(true);
    let key = AttemptKey::from_subject(bnd.subject);
    let u = rustix::process::getuid().as_raw();
    let g = rustix::process::getgid().as_raw();
    let mut cur = bnd.owner;
    (cur.uid, cur.primary_gid) = (u, g);
    let qp = rt_path.join(ep::QMP_SOCKET_NAME);
    let gp = rt_path.join(ep::GUEST_SOCKET_NAME);
    let decoy = temp.path().join("decoy");
    fs::create_dir(&decoy).unwrap();
    let dl = UnixListener::bind(decoy.join(ep::QMP_SOCKET_NAME)).unwrap();
    let (dir, identity, mount_id) = open_rt_pin(&rt_path);
    let prt = sc::PinnedRuntimeDir {
        dir,
        identity,
        mount_id,
        path: rt_path,
    };
    let ko = ep::KernelEndpointObserver;
    assert!(ko.verify_pre_exec(&prt, cur).is_ok());
    let ql = UnixListener::bind(&qp).unwrap();
    assert_eq!(ko.verify_pre_exec(&prt, cur), Err(Refusal::Network));
    let gl = UnixListener::bind(&gp).unwrap();
    let ds = UnixStream::connect(decoy.join(ep::QMP_SOCKET_NAME)).unwrap();
    let _da = dl.accept().unwrap();
    let bad = ep::pin_connected_stream(&prt, ds, ep::QMP_SOCKET_NAME, pid, cur);
    assert_eq!(bad.err(), Some(Refusal::Network));
    if (bnd.owner.uid, bnd.owner.primary_gid) == (u, g) {
        let d = issuer.connect_registered_endpoints(&bnd, key).unwrap();
        assert_ne!(d.monitor, d.guest);
        let (_qa, _ga) = (ql.accept().unwrap(), gl.accept().unwrap());
        ql.set_nonblocking(true).unwrap();
        gl.set_nonblocking(true).unwrap();
        let dup = issuer.connect_registered_endpoints(&bnd, key);
        assert_eq!(dup, Err(Refusal::Network));
        assert_eq!(ql.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        assert_eq!(gl.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        let st = EndpointObservationStage::Connected;
        assert!(issuer.endpoints(&bnd, st, key).is_ok());
        drop(ql);
        fs::remove_file(&qp).unwrap();
        let _r = UnixListener::bind(&qp).unwrap();
        let after = issuer.endpoints(&bnd, st, key);
        assert_eq!(after.err(), Some(Refusal::Network));
    }
}
