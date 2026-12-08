//! Endpoint lease, retirement and pidfd-only containment tests.
#![forbid(unsafe_code)]

use std::{
    ffi::CString,
    fs::{self, File},
    io::{Read, Write},
    os::{
        fd::{AsFd, AsRawFd},
        unix::net::UnixStream,
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rustix::{fs as rfs, io::Errno};
use tokio::io::AsyncWriteExt;

use super::super::{
    AttemptKey, ChildClosureReceipt, EndpointSlot, InstalledIssuer, child as ch,
    endpoints::{self as ep, ConnectedEndpoints, PinnedStream},
    scope as sc,
};
use crate::vm::{
    Id,
    linux_cgroup_spawn::{Access, RemapEntry, RemapPlan, SpawnOutcome, WaitOutcome, native as cgn},
    linux_test_admission::{
        Binding, Refusal, Result, owner_custody::ScopeIdentity, tests::make_binding,
    },
    paths::FileIdentity,
};

pub(in crate::vm) struct State {
    pub(super) enrolled: sc::EnrolledRecord,
    rt: (File, FileIdentity, u64, PathBuf),
    live_child: bool,
}
pub(in crate::vm) struct Env(Arc<Mutex<State>>);
impl sc::ScopeObserver for Env {
    fn read_enrollment(&self) -> Result<sc::EnrolledRecord> {
        Ok(self.0.lock().unwrap().enrolled)
    }
    fn observe_live_scope(&self, _: &sc::EnrolledRecord) -> Result<ScopeIdentity> {
        Ok(self.0.lock().unwrap().enrolled.scope)
    }
    fn runtime_directory(&self) -> Result<sc::PinnedRuntimeDir> {
        let s = self.0.lock().unwrap();
        let dir = s.rt.0.try_clone().map_err(|_| Refusal::Binding)?;
        let (identity, mount_id, path) = (s.rt.1, s.rt.2, s.rt.3.clone());
        Ok(sc::PinnedRuntimeDir {
            dir,
            identity,
            mount_id,
            path,
        })
    }
    fn procfs(&self) -> Result<File> {
        File::open("/proc").map_err(|_| Refusal::Binding)
    }
}
impl ch::ChildSnapshotSource for Env {
    fn observe(&self, _: &ch::RegisteredChild, _: &ScopeIdentity) -> Result<ch::ChildObservation> {
        Err(Refusal::Child)
    }
    fn is_live(&self, _: &ch::RegisteredChild) -> Result<bool> {
        Ok(self.0.lock().unwrap().live_child)
    }
}
fn fid(st: &rfs::Stat) -> FileIdentity {
    let (volume, file) = (st.st_dev, u128::from(st.st_ino).to_le_bytes());
    FileIdentity { volume, file }
}
fn ident(volume: u64, b: u8) -> FileIdentity {
    let file = [b; 16];
    FileIdentity { volume, file }
}
pub(in crate::vm) struct Fx {
    _temp: tempfile::TempDir,
    pub(in crate::vm) binding: Binding,
    pub(in crate::vm) key: AttemptKey,
    pub(in crate::vm) state: Arc<Mutex<State>>,
    pub(in crate::vm) issuer: Arc<InstalledIssuer>,
}

pub(in crate::vm) fn fixture() -> Fx {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("runtime");
    fs::create_dir(&path).unwrap();
    let dir = File::open(&path).unwrap();
    let stx = crate::unix_ffi::storage::statx(dir.as_fd(), libc::STATX_MNT_ID_UNIQUE).unwrap();
    let id = fid(&rfs::fstat(&dir).unwrap());
    let mut binding = make_binding(Instant::now());
    let mut s = binding.owner_scope.identity();
    s.owner = binding.owner;
    (s.service.process, s.actor.process) = (sc::birth_id(4100, 1001), sc::birth_id(4200, 2002));
    let enrolled = sc::EnrolledRecord {
        scope: s,
        pids: (4100, 4200),
        starts: (1001, 2002),
        service_ids: (999, 999),
    };
    let state = Arc::new(Mutex::new(State {
        enrolled,
        rt: (dir, id, stx.stx_mnt_id, path),
        live_child: true,
    }));
    let mk = || Box::new(Env(Arc::clone(&state)));
    let issuer = InstalledIssuer::from_parts(mk(), mk(), Box::new(ep::KernelEndpointObserver));
    let issuer = Arc::new(issuer);
    binding.owner_scope = issuer.scope().unwrap();
    let key = AttemptKey::from_subject(binding.subject);
    register(&issuer, &binding, None);
    Fx {
        _temp: temp,
        binding,
        key,
        state,
        issuer,
    }
}

pub(in crate::vm) fn register(issuer: &InstalledIssuer, binding: &Binding, h: Option<cgn::Child>) {
    let key = AttemptKey::from_subject(binding.subject);
    let leaf = binding.hierarchy.scopes().last().unwrap().directory;
    let s = issuer.scope().unwrap().identity();
    let reg = ch::RegisteredChild {
        key,
        subject: binding.subject,
        identity: sc::birth_id(4300, 9009),
        pid: 4300,
        parent_pid: 4200,
        start_ticks: 9009,
        leaf,
        origin: (s.boot, s.actor.id, leaf.volume, leaf.file),
        expected_exe: ident(7, 0x55),
        expected_cgroup_path: "/arxcovo.slice/test-leaf".to_owned(),
        allowed_cpus: binding.peak.cpus.clone(),
        handle: h,
    };
    issuer.registry.lock().unwrap().children.insert(key, reg);
}

/// Installs a `Connected` slot for `key` whose pinned originals are one end of two
/// socket pairs; returns the QEMU-side peers. The pid is metadata only.
pub(in crate::vm) fn connect(fx: &Fx, key: AttemptKey) -> (UnixStream, UnixStream) {
    let ((qm, qp), (gm, gp)) = (UnixStream::pair().unwrap(), UnixStream::pair().unwrap());
    let pin = |stream, name| PinnedStream {
        stream,
        local_inode: ident(1, 1),
        listener_inode: ident(1, 2),
        expected_name: name,
        expected_full_path: PathBuf::from(name),
    };
    let conn = ConnectedEndpoints {
        key,
        child_pid: 4300,
        child_identity: sc::birth_id(4300, 9009),
        runtime_identity: ident(1, 3),
        runtime_mount_id: 1,
        monitor: Some(pin(qm, ep::QMP_SOCKET_NAME)),
        guest: Some(pin(gm, ep::GUEST_SOCKET_NAME)),
    };
    let slot = EndpointSlot::Connected(Box::new(conn));
    let reg = &fx.issuer.registry;
    reg.lock().unwrap().endpoints.insert(key, slot);
    for p in [&qp, &gp] {
        p.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    }
    (qp, gp)
}
fn is_eof(peer: &mut UnixStream) -> bool {
    matches!(peer.read(&mut [0u8; 8]), Ok(0))
}
/// Simulates the reap closing the issuer's metadata descriptors.
fn close_slot(fx: &Fx) {
    let mut reg = fx.issuer.registry.lock().unwrap();
    reg.endpoints.remove(&fx.key);
}
/// Polls the one-WNOHANG-probe reap up to a bounded deadline.
fn reap(issuer: &InstalledIssuer, key: AttemptKey) -> ChildClosureReceipt {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match issuer.wait_and_retire(key, deadline) {
            Ok(r) => return r,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => panic!("reap: {e:?}"),
        }
    }
}

#[test]
fn lease_is_one_shot_and_requires_connected_live_child() {
    let fx = fixture();
    let (issuer, b, key, net) = (&fx.issuer, &fx.binding, fx.key, Some(Refusal::Network));
    assert_eq!(issuer.lease_endpoints(b, key).err(), net);
    let slot = EndpointSlot::Connecting;
    issuer.registry.lock().unwrap().endpoints.insert(key, slot);
    assert_eq!(issuer.lease_endpoints(b, key).err(), net);
    let _peers = connect(&fx, fx.key);
    let mut other = fx.binding.subject;
    other.boot_nonce = [0x42; 16];
    let wrong = AttemptKey::from_subject(other);
    assert_eq!(issuer.lease_endpoints(b, wrong).err(), net);
    fx.state.lock().unwrap().live_child = false;
    assert_eq!(issuer.lease_endpoints(b, key).err(), net);
    fx.state.lock().unwrap().live_child = true;
    let (leases, retirement) = issuer.lease_endpoints(b, key).unwrap();
    let derived = issuer.derive_endpoints(b).unwrap();
    let want = (key, (derived.monitor, derived.guest));
    assert_eq!((retirement.key(), retirement.endpoints()), want);
    assert_eq!(issuer.lease_endpoints(b, key).err(), net);
    drop(leases);
    assert!(retirement.retired() && issuer.lease_endpoints(b, key).is_err());
    issuer.forget_lease(key);
    assert!(issuer.lease_endpoints(b, key).is_ok());
}

#[test]
fn async_lease_drop_closes_io_fd_before_retirement() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let fx = fixture();
    let (_qp, mut gp) = connect(&fx, fx.key);
    let (leases, retirement) = fx.issuer.lease_endpoints(&fx.binding, fx.key).unwrap();
    let mut guest = {
        let _ctx = rt.enter();
        leases.guest.into_async().unwrap()
    };
    rt.block_on(guest.write_all(b"hello")).unwrap();
    let mut got = [0u8; 5];
    gp.read_exact(&mut got).unwrap();
    let fd = guest.inner.as_raw_fd();
    let held = fid(&rfs::fstat(&guest.inner).unwrap());
    drop(leases.monitor);
    assert!(!retirement.retired() && &got == b"hello");
    drop(guest);
    assert!(retirement.retired());
    // The number is gone, or was reused by an unrelated descriptor.
    let path = format!("/proc/self/fd/{fd}");
    let now = rfs::statat(rfs::CWD, &path, rfs::AtFlags::empty());
    assert!(now.map_or_else(|e| e == Errno::NOENT, |st| fid(&st) != held));
    // Converting outside a runtime fails but still closes and retires.
    let fx = fixture();
    let _peers = connect(&fx, fx.key);
    let (leases, retirement) = fx.issuer.lease_endpoints(&fx.binding, fx.key).unwrap();
    drop(leases.monitor);
    assert!(leases.guest.into_async().is_err() && retirement.retired());
}

#[test]
fn peer_sees_eof_only_after_lease_and_metadata_close() {
    let fx = fixture();
    let (mut qp, mut gp) = connect(&fx, fx.key);
    let (leases, retirement) = fx.issuer.lease_endpoints(&fx.binding, fx.key).unwrap();
    (&leases.monitor.stream).write_all(b"qmp").unwrap();
    let mut got = [0u8; 3];
    qp.read_exact(&mut got).unwrap();
    drop(leases);
    assert!(retirement.retired() && &got == b"qmp");
    // The peer-proof originals stay pinned in the Connected slot until the reap.
    assert!(!fx.issuer.endpoint_slot_closed(fx.key).unwrap());
    assert!(!is_eof(&mut qp) && !is_eof(&mut gp));
    close_slot(&fx);
    assert!(is_eof(&mut qp) && is_eof(&mut gp));
}

#[test]
fn endpoint_slot_closed_turns_true_only_after_wait_and_retire() {
    let fx = fixture();
    let child = spawn_sleep(fx.key.spawn_attempt_id(), "30");
    register(&fx.issuer, &fx.binding, Some(child));
    let (mut qp, _gp) = connect(&fx, fx.key);
    drop(fx.issuer.lease_endpoints(&fx.binding, fx.key).unwrap());
    // A live child cannot be reaped, so the metadata slot persists.
    let early = fx.issuer.wait_and_retire(fx.key, Instant::now());
    assert_eq!(early.err(), Some(Refusal::CleanupUnconfirmed));
    assert!(!fx.issuer.endpoint_slot_closed(fx.key).unwrap() && !is_eof(&mut qp));
    fx.issuer.signal_registered(fx.key).unwrap();
    reap(&fx.issuer, fx.key);
    assert!(fx.issuer.endpoint_slot_closed(fx.key).unwrap() && is_eof(&mut qp));
}

pub(in crate::vm) fn spawn_sleep(attempt: Id, secs: &str) -> cgn::Child {
    let bin = ["/bin/sleep", "/usr/bin/sleep"];
    let bin = *bin.iter().find(|bin| Path::new(bin).exists()).unwrap();
    let null = |w: bool| File::options().read(!w).write(w).open("/dev/null").unwrap();
    let e = |destination, access| RemapEntry {
        destination,
        access,
    };
    let ents = [e(0, Access::Read), e(1, Access::Write), e(2, Access::Write)];
    let (exe, plan) = (File::open(bin).unwrap(), RemapPlan::new(&ents).unwrap());
    let argv = vec![CString::new(bin).unwrap(), CString::new(secs).unwrap()];
    let (input, output) = (null(false), null(true));
    let fds = [input.as_fd(), output.as_fd(), output.as_fd()];
    let exec = cgn::PreparedExec::new(exe.as_fd(), argv, Vec::new(), &plan, &fds).unwrap();
    let SpawnOutcome::Created(c) = cgn::spawn_pidfd_only(&exec, attempt) else {
        panic!("spawn")
    };
    c
}

#[test]
fn signal_registered_uses_original_pidfd_only() {
    let fx = fixture();
    let (issuer, key, lost) = (&fx.issuer, fx.key, Some(Refusal::CleanupUnconfirmed));
    // A registered entry without a held handle cannot be signalled by number.
    assert_eq!(issuer.signal_registered(key).err(), lost);
    let mut other = fx.binding.subject;
    other.boot_nonce = [0x43; 16];
    let unknown = AttemptKey::from_subject(other);
    assert_eq!(issuer.signal_registered(unknown).err(), lost);
    let child = spawn_sleep(key.spawn_attempt_id(), "30");
    register(issuer, &fx.binding, Some(child));
    issuer.signal_registered(key).unwrap();
    let (rk, _, _, outcome) = reap(issuer, key).parts();
    assert!(rk == key && matches!(outcome, WaitOutcome::Killed(_)));
    // Reaped: the entry is gone, so a late signal refuses instead of guessing.
    assert_eq!(issuer.signal_registered(key).err(), lost);
}
