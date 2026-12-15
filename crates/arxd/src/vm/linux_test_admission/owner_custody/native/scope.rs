//! Protected enrollment, invocation, namespace and policy observation.
#![forbid(unsafe_code)]

use std::{
    fs::File,
    io::Read,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::{Path, PathBuf},
};

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{self, AtFlags, Mode, OFlags},
    net::sockopt,
    process::{Pid, PidfdFlags, pidfd_open},
};

use super::{
    super::{FileIdentity, Id, Invocation, Owner, Refusal, Result, ScopeIdentity, ScopeWitness},
    open_proc_file, parse_proc_stat, read_ns, read_text, status_field,
};

pub(super) const INSTALLED_ROOT_COMPONENTS: [&str; 3] = ["run", "arxcovo", "installed"];
pub(super) const ENROLLMENT_FILE: &str = "owner-enrollment.v1";
pub(super) const ENROLLMENT_LEN: usize = 364;
const DIR_STATX: u32 =
    libc::STATX_TYPE | libc::STATX_INO | libc::STATX_NLINK | libc::STATX_MNT_ID_UNIQUE;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct EnrolledRecord {
    pub(super) scope: ScopeIdentity,
    pub(super) pids: (u32, u32),
    pub(super) starts: (u64, u64),
    pub(super) service_ids: (u32, u32),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LiveAuthorityGrant {
    pub(super) epochs: (Id, Id, Id),
    pub(super) invocations: (Id, Id),
    pub(super) owner_tags: (Id, Id),
    pub(super) policy_generation: u64,
    pub(super) workload_policy: [u8; 32],
}
pub(super) trait LiveAuthoritySource: Send + Sync {
    fn current_grant(&self) -> Result<LiveAuthorityGrant>;
}
pub(super) struct UnavailableAuthority;
impl LiveAuthoritySource for UnavailableAuthority {
    fn current_grant(&self) -> Result<LiveAuthorityGrant> {
        Err(Refusal::Binding)
    }
}
pub(super) struct PinnedRuntimeDir {
    pub(super) dir: File,
    pub(super) identity: FileIdentity,
    pub(super) mount_id: u64,
    pub(super) path: PathBuf,
}
pub(super) trait ScopeObserver: Send + Sync {
    fn read_enrollment(&self) -> Result<EnrolledRecord>;
    fn observe_live_scope(&self, expected: &EnrolledRecord) -> Result<ScopeIdentity>;
    fn runtime_directory(&self) -> Result<PinnedRuntimeDir>;
    fn procfs(&self) -> Result<File>;
}

type DirAnchor = (u64, FileIdentity, u32);
type ProcSample = (u32, u64, u32, u32, FileIdentity, [Id; 4]);
pub(super) struct KernelScopeObserver {
    base: (Option<File>, DirAnchor, bool, (Id, Id)),
    steps: Vec<(String, DirAnchor)>,
    procfs: File,
    anchor: (u64, FileIdentity),
    peer: UnixStream,
    authority: Box<dyn LiveAuthoritySource>,
    pidfds: (
        OwnedFd,
        OwnedFd,
        Option<crate::service::linux_test_installed::peer::registered::ScopeSource>,
    ),
    runtime: (FileIdentity, u64, PathBuf, (u32, u32)),
}
impl KernelScopeObserver {
    pub(super) fn open_installed(
        peer: &UnixStream,
        authority: impl LiveAuthoritySource + 'static,
    ) -> Result<Self> {
        let a = Box::new(authority);
        // ADR 0101 (c): production evidence comes only from the registered pair.
        let source =
            crate::service::linux_test_installed::peer::registered::ScopeSource::registered()
                .map_err(bind)?;
        Self::open_with(
            None,
            &INSTALLED_ROOT_COMPONENTS,
            peer,
            a,
            true,
            Some(source),
        )
    }
    #[cfg(test)]
    pub(super) fn open_for_test(
        base: (&File, &Path),
        comps: &[&str],
        peer: &UnixStream,
        auth: Box<dyn LiveAuthoritySource>,
    ) -> Result<Self> {
        Self::open_with(Some(base), comps, peer, auth, false, None)
    }
    fn open_with(
        base: Option<(&File, &Path)>,
        comps: &[&str],
        peer: &UnixStream,
        authority: Box<dyn LiveAuthoritySource>,
        req_root: bool,
        source: Option<crate::service::linux_test_installed::peer::registered::ScopeSource>,
    ) -> Result<Self> {
        let procfs = open_dir(fs::CWD, "/proc")?;
        if fs::fstatfs(&procfs).map_err(bind)?.f_type != libc::PROC_SUPER_MAGIC {
            return Err(Refusal::Binding);
        }
        let hns = host_ns(&procfs)?;
        let cf = |f: &File| f.try_clone().map_err(bind);
        let (bf, mut cur, mut path) = match base {
            Some((d, p)) => (Some(cf(d)?), cf(d)?, p.to_path_buf()),
            None => (None, open_dir(fs::CWD, "/")?, PathBuf::from("/")),
        };
        let ba = inspect_dir(&cur, req_root, None)?;
        let mut steps = Vec::with_capacity(comps.len());
        for &c in comps {
            cur = open_dir(&cur, c)?;
            steps.push((c.to_owned(), inspect_dir(&cur, req_root, None)?));
            path.push(c);
        }
        let mnt = steps.last().map_or(ba.0, |(_, a)| a.0);
        let (rec, anchor) = read_enrollment_at(&cur, mnt, req_root)?;
        let peer_c = peer.try_clone().map_err(bind)?;
        verify_peer(&peer_c, rec.pids.0, rec.service_ids)?;
        if req_root && source.is_none() {
            return Err(Refusal::Binding);
        }
        if let Some(src) = &source {
            let invocations = (rec.scope.service.id, rec.scope.actor.id);
            src.check_record(
                rec.pids,
                rec.starts,
                rec.service_ids,
                invocations,
                rec.scope.boot,
            )
            .map_err(bind)?;
        }
        let me = u32::try_from(rustix::process::getpid().as_raw_nonzero().get()).map_err(bind)?;
        if !(me == rec.pids.1 || (!req_root && me == rec.pids.0)) || rec.pids.0 == rec.pids.1 {
            return Err(Refusal::Binding);
        }
        let oids = (rec.scope.owner.uid, rec.scope.owner.primary_gid);
        let rt_a = inspect_dir(&open_dir(&cur, "runtime")?, false, Some(oids))?;
        let pfd = |p| {
            let pid = Pid::from_raw(i32::try_from(p).map_err(bind)?).ok_or(Refusal::Binding)?;
            pidfd_open(pid, PidfdFlags::NONBLOCK).map_err(bind)
        };
        // The service's original `SO_PEERPIDFD`; never a pidfd reopened from its PID.
        let service = match &source {
            Some(src) => src.service_pidfd(&peer_c).map_err(bind)?,
            #[cfg(test)]
            None => pfd(rec.pids.0)?,
            #[cfg(not(test))]
            None => return Err(Refusal::Binding),
        };
        let obs = Self {
            base: (bf, ba, req_root, hns),
            steps,
            procfs,
            anchor,
            peer: peer_c,
            authority,
            pidfds: (service, pfd(rec.pids.1)?, source),
            runtime: (rt_a.1, rt_a.0, path.join("runtime"), oids),
        };
        (obs.observe_live_scope(&rec)? == rec.scope)
            .then_some(obs)
            .ok_or(Refusal::Binding)
    }
    fn revalidate_root(&self) -> Result<(File, u64)> {
        let mut cur = match &self.base.0 {
            Some(d) => d.try_clone().map_err(bind)?,
            None => open_dir(fs::CWD, "/")?,
        };
        if host_ns(&self.procfs)? != self.base.3
            || inspect_dir(&cur, self.base.2, None)? != self.base.1
        {
            return Err(Refusal::Binding);
        }
        for (name, exp) in &self.steps {
            cur = open_dir(&cur, name)?;
            if inspect_dir(&cur, self.base.2, None)? != *exp {
                return Err(Refusal::Binding);
            }
        }
        Ok((cur, self.steps.last().map_or(self.base.1.0, |(_, a)| a.0)))
    }
}
impl ScopeObserver for KernelScopeObserver {
    fn read_enrollment(&self) -> Result<EnrolledRecord> {
        let (dir, mnt) = self.revalidate_root()?;
        let (rec, anc) = read_enrollment_at(&dir, mnt, self.base.2)?;
        (anc == self.anchor).then_some(rec).ok_or(Refusal::Binding)
    }
    fn observe_live_scope(&self, exp: &EnrolledRecord) -> Result<ScopeIdentity> {
        let hook = crate::service::linux_test_installed::peer::registered::ScopeHook::capture();
        let _root = self.revalidate_root()?;
        verify_peer(&self.peer, exp.pids.0, exp.service_ids)?;
        let g = self.authority.current_grant()?;
        let boot = read_boot_id(&self.procfs)?;
        let (p0, p1) = (self.pidfds.0.as_fd(), self.pidfds.1.as_fd());
        // A registered source samples the service from authenticated registration evidence and
        // its retained original pidfd, never from cross-UID procfs.
        let s: ProcSample = match &self.pidfds.2 {
            Some(src) => {
                let seen = (exp.pids.0, exp.service_ids, exp.starts.0);
                let (pid, start, uid, gid, img, ns) =
                    src.service(p0, seen, g.invocations).map_err(bind)?;
                let image = FileIdentity {
                    volume: img.0,
                    file: u128::from(img.1).to_le_bytes(),
                };
                (
                    pid,
                    start,
                    uid,
                    gid,
                    image,
                    ns.map(|n| u128::from(n).to_le_bytes()),
                )
            }
            #[cfg(test)]
            None => observe_proc(&self.procfs, exp.pids.0, p0, exp.service_ids, exp.starts.0)?,
            #[cfg(not(test))]
            None => return Err(Refusal::Binding),
        };
        let a = observe_proc(&self.procfs, exp.pids.1, p1, self.runtime.3, exp.starts.1)?;
        if s.0 == a.0 || s.5 != a.5 {
            return Err(Refusal::Binding);
        }
        let inv = |id, x: ProcSample| Invocation {
            id,
            process: birth_id(x.0, x.1),
            image: x.4,
        };
        let (peer, session) = g.owner_tags;
        let scope = ScopeIdentity {
            enrollment: g.epochs.0,
            issuer_epoch: g.epochs.1,
            service: inv(g.invocations.0, s),
            actor: inv(g.invocations.1, a),
            boot,
            pid_namespace: a.5[0],
            user_namespace: a.5[1],
            cgroup_namespace: a.5[2],
            mount_namespace: a.5[3],
            policy_generation: g.policy_generation,
            workload_policy: g.workload_policy,
            writer_epoch: g.epochs.2,
            owner: Owner {
                uid: a.2,
                primary_gid: a.3,
                peer,
                session,
            },
        };
        // The grant is re-read at return; the entered operation context must still hold.
        if self.authority.current_grant()? != g {
            return Err(Refusal::Binding);
        }
        hook.at_return(self.pidfds.2.as_ref(), (g.epochs.0, g.epochs.1))
            .map_err(bind)?;
        Ok(scope)
    }
    fn runtime_directory(&self) -> Result<PinnedRuntimeDir> {
        let (dir, _) = self.revalidate_root()?;
        let rt = open_dir(&dir, "runtime")?;
        let (mount_id, identity, _) = inspect_dir(&rt, false, Some(self.runtime.3))?;
        if (identity, mount_id) != (self.runtime.0, self.runtime.1) {
            return Err(Refusal::Binding);
        }
        Ok(PinnedRuntimeDir {
            dir: rt,
            identity,
            mount_id,
            path: self.runtime.2.clone(),
        })
    }
    fn procfs(&self) -> Result<File> {
        self.procfs.try_clone().map_err(bind)
    }
}
pub(super) struct ScopeProbe<'a>(&'a dyn ScopeObserver);
impl<'a> ScopeProbe<'a> {
    pub(super) fn new(observer: &'a dyn ScopeObserver) -> Self {
        Self(observer)
    }
}
impl ScopeWitness for ScopeProbe<'_> {
    fn enrollment(&self) -> Result<ScopeIdentity> {
        Ok(self.0.read_enrollment()?.scope)
    }
    fn observe_invocations(&self) -> Result<ScopeIdentity> {
        self.0.observe_live_scope(&self.0.read_enrollment()?)
    }
}
fn bind<E>(_: E) -> Refusal {
    Refusal::Binding
}
fn open_dir<Fd: AsFd>(dir: Fd, name: &str) -> Result<File> {
    let fl = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    fs::openat(dir, name, fl, Mode::empty())
        .map(File::from)
        .map_err(bind)
}
fn file_id(st: &fs::Stat) -> FileIdentity {
    let file = u128::from(st.st_ino).to_le_bytes();
    FileIdentity {
        volume: st.st_dev,
        file,
    }
}
/// Reads this process's mount and user namespace identities.
///
/// `/proc/self` is a kernel symlink, so an `O_NOFOLLOW` open of it always
/// fails with `ELOOP`; open the numeric `/proc/<tgid>` directory instead.
pub(super) fn host_ns(procfs: &File) -> Result<(Id, Id)> {
    let pid = rustix::process::getpid().as_raw_nonzero().get();
    let me = open_dir(procfs, &pid.to_string())?;
    Ok((read_ns(&me, "ns/mnt")?, read_ns(&me, "ns/user")?))
}
fn inspect_dir(dir: &File, req_root: bool, rt_ids: Option<(u32, u32)>) -> Result<DirAnchor> {
    let st = fs::fstat(dir).map_err(bind)?;
    let stx = crate::unix_ffi::storage::statx(dir.as_fd(), DIR_STATX).map_err(bind)?;
    let perm = match rt_ids {
        Some(i) => (st.st_uid, st.st_gid) == i && st.st_mode & 0o7777 == 0o700 && st.st_nlink >= 2,
        None => (!req_root || st.st_uid == 0) && st.st_mode & 0o022 == 0,
    };
    let ok = st.st_mode & libc::S_IFMT == libc::S_IFDIR
        && perm
        && stx.stx_mask & DIR_STATX == DIR_STATX
        && stx.stx_mnt_id != 0
        && stx.stx_ino != 0
        && stx.stx_nlink != 0;
    ok.then_some((stx.stx_mnt_id, file_id(&st), st.st_uid))
        .ok_or(Refusal::Binding)
}
fn verify_peer(peer: &UnixStream, pid: u32, (uid, gid): (u32, u32)) -> Result<()> {
    let fl = PollFlags::RDHUP | PollFlags::HUP | PollFlags::ERR;
    let mut fds = [PollFd::from_borrowed_fd(peer.as_fd(), fl)];
    let hung = poll(&mut fds, Some(&Timespec::default())).map_err(bind)? != 0
        && !fds[0].revents().is_empty();
    let c = sockopt::socket_peercred(peer).map_err(bind)?;
    let p = u32::try_from(c.pid.as_raw_nonzero().get()).map_err(bind)?;
    (!hung && (p, c.uid.as_raw(), c.gid.as_raw()) == (pid, uid, gid))
        .then_some(())
        .ok_or(Refusal::Binding)
}
pub(super) fn birth_id(pid: u32, start_ticks: u64) -> Id {
    let mut id = [0; 16];
    id[..4].copy_from_slice(&pid.to_le_bytes());
    id[4..12].copy_from_slice(&start_ticks.to_le_bytes());
    id
}
pub(super) fn pidfd_live(pidfd: BorrowedFd<'_>) -> Result<bool> {
    let mut fds = [PollFd::from_borrowed_fd(pidfd, PollFlags::IN)];
    Ok(poll(&mut fds, Some(&Timespec::default())).map_err(bind)? == 0)
}
fn read_enrollment_at(
    root: &File,
    root_mnt: u64,
    req_root: bool,
) -> Result<(EnrolledRecord, (u64, FileIdentity))> {
    let file = open_proc_file(root, ENROLLMENT_FILE)?;
    let st = fs::fstat(&file).map_err(bind)?;
    let fl = libc::STATX_MNT_ID_UNIQUE | libc::STATX_INO;
    let stx = crate::unix_ffi::storage::statx(file.as_fd(), fl).map_err(bind)?;
    let nm = fs::statat(root, ENROLLMENT_FILE, AtFlags::SYMLINK_NOFOLLOW).map_err(bind)?;
    let ok = st.st_mode & libc::S_IFMT == libc::S_IFREG
        && st.st_nlink == 1
        && (!req_root || st.st_uid == 0)
        && matches!(st.st_mode & 0o7777, 0o400 | 0o440)
        && usize::try_from(st.st_size).ok() == Some(ENROLLMENT_LEN)
        && stx.stx_mask & fl == fl
        && stx.stx_mnt_id == root_mnt
        && stx.stx_mnt_id != 0
        && (nm.st_dev, nm.st_ino) == (st.st_dev, st.st_ino);
    if !ok {
        return Err(Refusal::Binding);
    }
    let mut b = Vec::with_capacity(ENROLLMENT_LEN + 1);
    let lim = (ENROLLMENT_LEN + 1) as u64;
    file.take(lim).read_to_end(&mut b).map_err(bind)?;
    Ok((decode_enrollment(&b)?, (stx.stx_mnt_id, file_id(&st))))
}
fn rd<const N: usize>(b: &[u8], o: &mut usize) -> Result<[u8; N]> {
    let end = o.checked_add(N).ok_or(Refusal::Binding)?;
    let s = b.get(*o..end).ok_or(Refusal::Binding)?;
    *o = end;
    s.try_into().map_err(bind)
}
pub(super) fn decode_enrollment(b: &[u8]) -> Result<EnrolledRecord> {
    if b.len() != ENROLLMENT_LEN || &b[..8] != b"ARXENRL1" {
        return Err(Refusal::Binding);
    }
    let mut o = 8;
    let u4 = |o: &mut usize| Ok(u32::from_le_bytes(rd(b, o)?));
    let u8_ = |o: &mut usize| Ok(u64::from_le_bytes(rd(b, o)?));
    let inv = |o: &mut usize| -> Result<Invocation> {
        let (id, process, volume, file) = (rd(b, o)?, rd(b, o)?, u8_(o)?, rd(b, o)?);
        Ok(Invocation {
            id,
            process,
            image: FileIdentity { volume, file },
        })
    };
    let ver = u4(&mut o)?;
    let (uid, primary_gid, peer, session) =
        (u4(&mut o)?, u4(&mut o)?, rd(b, &mut o)?, rd(b, &mut o)?);
    let scope = ScopeIdentity {
        enrollment: rd(b, &mut o)?,
        issuer_epoch: rd(b, &mut o)?,
        service: inv(&mut o)?,
        actor: inv(&mut o)?,
        boot: rd(b, &mut o)?,
        pid_namespace: rd(b, &mut o)?,
        user_namespace: rd(b, &mut o)?,
        cgroup_namespace: rd(b, &mut o)?,
        mount_namespace: rd(b, &mut o)?,
        policy_generation: u8_(&mut o)?,
        workload_policy: rd(b, &mut o)?,
        writer_epoch: rd(b, &mut o)?,
        owner: Owner {
            uid,
            primary_gid,
            peer,
            session,
        },
    };
    let (p0, p1, s0, s1) = (u4(&mut o)?, u4(&mut o)?, u8_(&mut o)?, u8_(&mut o)?);
    let service_ids = (u4(&mut o)?, u4(&mut o)?);
    if ver != 1
        || p0 == 0
        || p1 == 0
        || p0 == p1
        || s0 == 0
        || s1 == 0
        || scope.service.process != birth_id(p0, s0)
        || scope.actor.process != birth_id(p1, s1)
    {
        return Err(Refusal::Binding);
    }
    Ok(EnrolledRecord {
        scope,
        pids: (p0, p1),
        starts: (s0, s1),
        service_ids,
    })
}
fn read_boot_id(procfs: &File) -> Result<Id> {
    let fl = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = procfs.try_clone().map_err(bind)?;
    for n in ["sys", "kernel", "random"] {
        dir = File::from(fs::openat(&dir, n, fl, Mode::empty()).map_err(bind)?);
    }
    let mut boot = [0; 16];
    let text = read_text(open_proc_file(&dir, "boot_id")?, 64)?;
    hex::decode_to_slice(text.trim().replace('-', ""), &mut boot).map_err(bind)?;
    (boot != [0; 16]).then_some(boot).ok_or(Refusal::Binding)
}
fn observe_proc(
    procfs: &File,
    pid: u32,
    pidfd: BorrowedFd<'_>,
    ids: (u32, u32),
    exp_start: u64,
) -> Result<ProcSample> {
    if !pidfd_live(pidfd)? {
        return Err(Refusal::Binding);
    }
    let dir = open_dir(procfs, &pid.to_string())?;
    let (_, start, _) = parse_proc_stat(&read_text(open_proc_file(&dir, "stat")?, 4096)?)?;
    let st_txt = read_text(open_proc_file(&dir, "status")?, 64 * 1024)?;
    if start != exp_start {
        return Err(Refusal::Binding);
    }
    for (k, exp) in [("Uid:", ids.0), ("Gid:", ids.1)] {
        let mut it = status_field(&st_txt, k)?.split_ascii_whitespace();
        let all = (0..4).all(|_| it.next().and_then(|w| w.parse::<u32>().ok()) == Some(exp));
        if !all || it.next().is_some() {
            return Err(Refusal::Binding);
        }
    }
    let fl = OFlags::PATH | OFlags::CLOEXEC;
    let exe = File::from(fs::openat(&dir, "exe", fl, Mode::empty()).map_err(bind)?);
    let img = file_id(&fs::fstat(&exe).map_err(bind)?);
    let mut nss = [[0; 16]; 4];
    for (i, n) in ["ns/pid", "ns/user", "ns/cgroup", "ns/mnt"]
        .into_iter()
        .enumerate()
    {
        nss[i] = read_ns(&dir, n)?;
    }
    pidfd_live(pidfd)?
        .then_some((pid, start, ids.0, ids.1, img, nss))
        .ok_or(Refusal::Binding)
}
