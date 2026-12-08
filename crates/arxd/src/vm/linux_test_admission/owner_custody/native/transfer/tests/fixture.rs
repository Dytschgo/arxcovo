//! The owner-side native guest fixture shared by the transfer, fence, gate,
//! recovery, closure, birth and live tests: a scripted installed scope, a
//! scripted registered child (pid 4300) and an echoing endpoint observer.
#![forbid(unsafe_code)]

use std::{
    ffi::CString,
    fs::{self, File},
    os::{fd::AsFd, unix::net::UnixStream},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rustix::{fs as rfs, process as rp};

use super::super::super::{
    AttemptKey, EndpointSlot, InstalledIssuer, child as ch,
    endpoints::{self as ep, ConnectedEndpoints, PinnedStream},
    scope as sc,
};
use crate::vm::{
    Id,
    linux_cgroup_spawn::{Access, RemapEntry, RemapPlan, SpawnOutcome, native as cgn},
    linux_test_admission::{
        Binding, Owner, Refusal, Result,
        owner_custody::{Credentials, ScopeIdentity},
        tests::make_binding,
    },
    paths::FileIdentity,
};

pub(in crate::vm) struct State {
    pub(in super::super) enrolled: sc::EnrolledRecord,
    rt: (File, FileIdentity, u64, PathBuf),
    pub(super) live_child: bool,
    /// The scripted child's independent earliest leaf; `None` refuses.
    pub(in crate::vm) child_leaf: Option<FileIdentity>,
}
struct Env(Arc<Mutex<State>>);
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
/// Scripts the `register()` child (pid 4300, parent 4200, tick 9009) as the
/// kernel and the independent producers would report it.
impl ch::ChildSnapshotSource for Env {
    fn observe(&self, e: &ch::RegisteredChild, s: &ScopeIdentity) -> Result<ch::ChildObservation> {
        let earliest_leaf = self.0.lock().unwrap().child_leaf.ok_or(Refusal::Child)?;
        let (uids, gids) = ([s.owner.uid; 4], [s.owner.primary_gid; 4]);
        let (masks, no_new_privs, groups) = ([0; 5], 1, 0);
        let nss = [
            s.pid_namespace,
            s.user_namespace,
            s.cgroup_namespace,
            s.mount_namespace,
        ];
        let thread = ch::ThreadSample {
            tid: 4300,
            policy: 0,
            credentials: Credentials {
                uids,
                gids,
                masks,
                no_new_privs,
                groups,
            },
            allowed_cpus: e.allowed_cpus.clone(),
            nss,
        };
        let independent = ch::IndependentChildEvidence {
            earliest_leaf,
            boot_operation: e.subject.operation,
            kvm_api: 12,
            kvm_birth: sc::birth_id(4300, 9009),
            workload_policy: s.workload_policy,
            policy_generation: s.policy_generation,
        };
        let (pid, parent_pid, start_ticks, executable) = (4300, 4200, 9009, ident(7, 0x55));
        let (live_before, live_after, threads_stable) = (true, true, true);
        let cgroup_path = "/arxcovo.slice/test-leaf".to_owned();
        Ok(ch::ChildObservation {
            pid,
            parent_pid,
            start_ticks,
            live_before,
            live_after,
            executable,
            cgroup_path,
            threads_stable,
            threads: vec![thread],
            independent,
        })
    }
    fn is_live(&self, _: &ch::RegisteredChild) -> Result<bool> {
        Ok(self.0.lock().unwrap().live_child)
    }
}
/// Echoes the pinned stream's identities as the registered child's peer.
impl ep::EndpointObserver for Env {
    fn verify_pre_exec(&self, rt: &sc::PinnedRuntimeDir, owner: Owner) -> Result<()> {
        ep::KernelEndpointObserver.verify_pre_exec(rt, owner)
    }
    fn observe_connected_stream(
        &self,
        _: &sc::PinnedRuntimeDir,
        p: &ep::PinnedStream,
        o: Owner,
    ) -> Result<ep::SocketPeerInfo> {
        let (local_inode, listener_inode) = (p.local_inode, p.listener_inode);
        let (pid, uid, gid, named_role_match) = (4300, o.uid, o.primary_gid, true);
        Ok(ep::SocketPeerInfo {
            pid,
            uid,
            gid,
            local_inode,
            listener_inode,
            named_role_match,
        })
    }
}
pub(super) fn fid(st: &rfs::Stat) -> FileIdentity {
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
    rfs::chmod(&path, rfs::Mode::RWXU).unwrap();
    let dir = File::open(&path).unwrap();
    let stx = crate::unix_ffi::storage::statx(dir.as_fd(), libc::STATX_MNT_ID_UNIQUE).unwrap();
    let id = fid(&rfs::fstat(&dir).unwrap());
    let mut binding = make_binding(Instant::now());
    // The private runtime directory belongs to the owner (an eligible test user).
    let (uid, gid) = (rp::getuid().as_raw(), rp::getgid().as_raw());
    if uid >= 1000 && gid >= 1 {
        (binding.owner.uid, binding.owner.primary_gid) = (uid, gid);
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
    let state = Arc::new(Mutex::new(State {
        enrolled,
        rt: (dir, id, stx.stx_mnt_id, path),
        live_child: true,
        child_leaf: Some(binding.hierarchy.scopes().last().unwrap().directory),
    }));
    let mk = || Box::new(Env(Arc::clone(&state)));
    let issuer = InstalledIssuer::from_parts(mk(), mk(), mk());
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
    let pin = |stream, name, b| PinnedStream {
        stream,
        local_inode: ident(1, b),
        listener_inode: ident(2, b),
        expected_name: name,
        expected_full_path: PathBuf::from(name),
    };
    let (runtime_identity, runtime_mount_id) = {
        let s = fx.state.lock().unwrap();
        (s.rt.1, s.rt.2)
    };
    let conn = ConnectedEndpoints {
        key,
        child_pid: 4300,
        child_identity: sc::birth_id(4300, 9009),
        runtime_identity,
        runtime_mount_id,
        monitor: Some(pin(qm, ep::QMP_SOCKET_NAME, 1)),
        guest: Some(pin(gm, ep::GUEST_SOCKET_NAME, 2)),
    };
    let slot = EndpointSlot::Connected(Box::new(conn));
    let reg = &fx.issuer.registry;
    reg.lock().unwrap().endpoints.insert(key, slot);
    for p in [&qp, &gp] {
        p.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    }
    (qp, gp)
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
