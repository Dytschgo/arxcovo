//! Protected enrollment, invocation, namespace and policy observation.
#![forbid(unsafe_code)]

use std::{
    fs::File,
    io::Read,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::net::UnixStream,
    },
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
const ENROLLMENT_MAGIC: &[u8; 8] = b"ARXENRL1";
pub(super) const ENROLLMENT_LEN: usize = 364;
const OPEN_DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct EnrollmentAnchor {
    pub(super) mount_id: u64,
    pub(super) identity: FileIdentity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct EnrolledRecord {
    pub(super) scope: ScopeIdentity,
    pub(super) service_pid: u32,
    pub(super) actor_pid: u32,
    pub(super) service_start_ticks: u64,
    pub(super) actor_start_ticks: u64,
    pub(super) service_uid: u32,
    pub(super) service_gid: u32,
}

pub(super) trait ScopeObserver: Send + Sync {
    fn read_enrollment(&self) -> Result<EnrolledRecord>;
    fn observe_live_scope(&self, expected: &EnrolledRecord) -> Result<ScopeIdentity>;
    fn runtime_directory(&self) -> Result<(File, FileIdentity)>;
    fn procfs(&self) -> Result<File>;
}

pub(super) struct KernelScopeObserver {
    dir: File,
    procfs: File,
    mount_id: u64,
    anchor: EnrollmentAnchor,
    service_pidfd: OwnedFd,
    actor_pidfd: OwnedFd,
    runtime_dir: File,
    runtime_identity: FileIdentity,
}

impl KernelScopeObserver {
    pub(super) fn open_installed(peer: &UnixStream) -> Result<Self> {
        let dir = open_pinned_root(&INSTALLED_ROOT_COMPONENTS)?;
        let flags =
            libc::STATX_TYPE | libc::STATX_INO | libc::STATX_NLINK | libc::STATX_MNT_ID_UNIQUE;
        let stx = crate::unix_ffi::storage::statx(dir.as_fd(), flags).map_err(bind)?;
        let procfs = open_dir(fs::CWD, "/proc")?;
        if stx.stx_mask & flags != flags
            || u32::from(stx.stx_mode) & libc::S_IFMT != libc::S_IFDIR
            || stx.stx_mnt_id == 0
            || stx.stx_ino == 0
            || stx.stx_nlink == 0
            || fs::fstatfs(&procfs).map_err(bind)?.f_type != libc::PROC_SUPER_MAGIC
        {
            return Err(Refusal::Binding);
        }
        let (rec, anchor) = read_verified_enrollment(&dir, stx.stx_mnt_id, true)?;
        let creds = sockopt::socket_peercred(peer).map_err(bind)?;
        let peer_pid = u32::try_from(creds.pid.as_raw_nonzero().get()).map_err(bind)?;
        let self_pid =
            u32::try_from(rustix::process::getpid().as_raw_nonzero().get()).map_err(bind)?;
        let runtime_dir = open_dir(&dir, "runtime")?;
        let rstat = fs::fstat(&runtime_dir).map_err(bind)?;
        if peer_pid != rec.service_pid
            || creds.uid.as_raw() != rec.service_uid
            || creds.gid.as_raw() != rec.service_gid
            || self_pid != rec.actor_pid
            || rec.service_pid == rec.actor_pid
            || rstat.st_mode & libc::S_IFMT != libc::S_IFDIR
            || rstat.st_uid != rec.scope.owner.uid
            || rstat.st_gid != rec.scope.owner.primary_gid
            || rstat.st_mode & 0o7777 != 0o700
            || rstat.st_nlink < 2
        {
            return Err(Refusal::Binding);
        }
        let pidfd = |p: u32| -> Result<OwnedFd> {
            let pid = Pid::from_raw(i32::try_from(p).map_err(bind)?).ok_or(Refusal::Binding)?;
            pidfd_open(pid, PidfdFlags::NONBLOCK).map_err(bind)
        };
        let observer = Self {
            dir,
            procfs,
            mount_id: stx.stx_mnt_id,
            anchor,
            service_pidfd: pidfd(rec.service_pid)?,
            actor_pidfd: pidfd(rec.actor_pid)?,
            runtime_dir,
            runtime_identity: file_id(&rstat),
        };
        (observer.observe_live_scope(&rec)? == rec.scope)
            .then_some(observer)
            .ok_or(Refusal::Binding)
    }
}

impl ScopeObserver for KernelScopeObserver {
    fn read_enrollment(&self) -> Result<EnrolledRecord> {
        let (rec, anchor) = read_verified_enrollment(&self.dir, self.mount_id, true)?;
        (anchor == self.anchor)
            .then_some(rec)
            .ok_or(Refusal::Binding)
    }

    fn observe_live_scope(&self, exp: &EnrolledRecord) -> Result<ScopeIdentity> {
        let boot = read_boot_id(&self.procfs)?;
        let svc = observe_process(
            &self.procfs,
            exp.service_pid,
            self.service_pidfd.as_fd(),
            (exp.service_uid, exp.service_gid),
            exp.service_start_ticks,
        )?;
        let act = observe_process(
            &self.procfs,
            exp.actor_pid,
            self.actor_pidfd.as_fd(),
            (exp.scope.owner.uid, exp.scope.owner.primary_gid),
            exp.actor_start_ticks,
        )?;
        if svc.0 == act.0 || svc.3 != act.3 {
            return Err(Refusal::Binding);
        }
        Ok(ScopeIdentity {
            service: Invocation {
                id: exp.scope.service.id,
                process: birth_id(svc.0, svc.1),
                image: svc.2,
            },
            actor: Invocation {
                id: exp.scope.actor.id,
                process: birth_id(act.0, act.1),
                image: act.2,
            },
            boot,
            pid_namespace: act.3[0],
            user_namespace: act.3[1],
            cgroup_namespace: act.3[2],
            mount_namespace: act.3[3],
            ..exp.scope
        })
    }

    fn runtime_directory(&self) -> Result<(File, FileIdentity)> {
        Ok((
            self.runtime_dir.try_clone().map_err(bind)?,
            self.runtime_identity,
        ))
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
    fs::openat(dir, name, OPEN_DIR, Mode::empty())
        .map(File::from)
        .map_err(bind)
}
fn file_id(st: &rustix::fs::Stat) -> FileIdentity {
    FileIdentity {
        volume: st.st_dev,
        file: u128::from(st.st_ino).to_le_bytes(),
    }
}

pub(super) fn birth_id(pid: u32, start_ticks: u64) -> Id {
    let mut id = [0; 16];
    id[..4].copy_from_slice(&pid.to_le_bytes());
    id[4..12].copy_from_slice(&start_ticks.to_le_bytes());
    id
}

pub(super) fn pidfd_live(pidfd: BorrowedFd<'_>) -> Result<bool> {
    Ok(poll(
        &mut [PollFd::from_borrowed_fd(pidfd, PollFlags::IN)],
        Some(&Timespec::default()),
    )
    .map_err(bind)?
        == 0)
}

fn open_pinned_root(components: &[&str]) -> Result<File> {
    let check = |dir: &File| -> Result<()> {
        let st = fs::fstat(dir).map_err(bind)?;
        (st.st_mode & libc::S_IFMT == libc::S_IFDIR && st.st_uid == 0 && st.st_mode & 0o022 == 0)
            .then_some(())
            .ok_or(Refusal::Binding)
    };
    let mut cur = open_dir(fs::CWD, "/")?;
    for c in components {
        check(&cur)?;
        cur = open_dir(&cur, c)?;
    }
    check(&cur)?;
    Ok(cur)
}

pub(super) fn read_verified_enrollment(
    root: &File,
    root_mount_id: u64,
    require_root: bool,
) -> Result<(EnrolledRecord, EnrollmentAnchor)> {
    let file = open_proc_file(root, ENROLLMENT_FILE)?;
    let st = fs::fstat(&file).map_err(bind)?;
    let stx_flags = libc::STATX_MNT_ID_UNIQUE | libc::STATX_INO;
    let stx = crate::unix_ffi::storage::statx(file.as_fd(), stx_flags).map_err(bind)?;
    let named = fs::statat(root, ENROLLMENT_FILE, AtFlags::SYMLINK_NOFOLLOW).map_err(bind)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG
        || st.st_nlink != 1
        || (require_root && st.st_uid != 0)
        || !matches!(st.st_mode & 0o7777, 0o400 | 0o440)
        || usize::try_from(st.st_size).ok() != Some(ENROLLMENT_LEN)
        || stx.stx_mask & stx_flags != stx_flags
        || stx.stx_mnt_id != root_mount_id
        || stx.stx_mnt_id == 0
        || named.st_dev != st.st_dev
        || named.st_ino != st.st_ino
    {
        return Err(Refusal::Binding);
    }
    let mut bytes = Vec::with_capacity(ENROLLMENT_LEN + 1);
    file.take(u64::try_from(ENROLLMENT_LEN + 1).map_err(bind)?)
        .read_to_end(&mut bytes)
        .map_err(bind)?;
    Ok((
        decode_enrollment(&bytes)?,
        EnrollmentAnchor {
            mount_id: stx.stx_mnt_id,
            identity: file_id(&st),
        },
    ))
}

struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (h, t) = self.0.split_at_checked(N).ok_or(Refusal::Binding)?;
        self.0 = t;
        h.try_into().map_err(bind)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take()?))
    }
    fn inv(&mut self) -> Result<Invocation> {
        Ok(Invocation {
            id: self.take()?,
            process: self.take()?,
            image: FileIdentity {
                volume: self.u64()?,
                file: self.take()?,
            },
        })
    }
}

pub(super) fn decode_enrollment(b: &[u8]) -> Result<EnrolledRecord> {
    if b.len() != ENROLLMENT_LEN || &b[..8] != ENROLLMENT_MAGIC {
        return Err(Refusal::Binding);
    }
    let mut r = Reader(&b[8..]);
    if r.u32()? != 1 {
        return Err(Refusal::Binding);
    }
    let owner = Owner {
        uid: r.u32()?,
        primary_gid: r.u32()?,
        peer: r.take()?,
        session: r.take()?,
    };
    let scope = ScopeIdentity {
        enrollment: r.take()?,
        issuer_epoch: r.take()?,
        service: r.inv()?,
        actor: r.inv()?,
        boot: r.take()?,
        pid_namespace: r.take()?,
        user_namespace: r.take()?,
        cgroup_namespace: r.take()?,
        mount_namespace: r.take()?,
        policy_generation: r.u64()?,
        workload_policy: r.take()?,
        writer_epoch: r.take()?,
        owner,
    };
    let rec = EnrolledRecord {
        scope,
        service_pid: r.u32()?,
        actor_pid: r.u32()?,
        service_start_ticks: r.u64()?,
        actor_start_ticks: r.u64()?,
        service_uid: r.u32()?,
        service_gid: r.u32()?,
    };
    (rec.service_pid != 0
        && rec.actor_pid != 0
        && rec.service_pid != rec.actor_pid
        && rec.service_start_ticks != 0
        && rec.actor_start_ticks != 0
        && rec.scope.service.process == birth_id(rec.service_pid, rec.service_start_ticks)
        && rec.scope.actor.process == birth_id(rec.actor_pid, rec.actor_start_ticks))
    .then_some(rec)
    .ok_or(Refusal::Binding)
}

fn read_boot_id(procfs: &File) -> Result<Id> {
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir = ["sys", "kernel", "random"].into_iter().try_fold(
        procfs.try_clone().map_err(bind)?,
        |d, n| {
            fs::openat(&d, n, flags, Mode::empty())
                .map(File::from)
                .map_err(bind)
        },
    )?;
    let mut boot = [0; 16];
    let text = read_text(open_proc_file(&dir, "boot_id")?, 64)?;
    hex::decode_to_slice(text.trim().replace('-', ""), &mut boot).map_err(bind)?;
    (boot != [0; 16]).then_some(boot).ok_or(Refusal::Binding)
}

fn observe_process(
    procfs: &File,
    pid: u32,
    pidfd: BorrowedFd<'_>,
    ids: (u32, u32),
    start_exp: u64,
) -> Result<(u32, u64, FileIdentity, [Id; 4])> {
    if !pidfd_live(pidfd)? {
        return Err(Refusal::Binding);
    }
    let dir = open_dir(procfs, &pid.to_string())?;
    let (_, start, _) = parse_proc_stat(&read_text(open_proc_file(&dir, "stat")?, 4096)?)?;
    let status = read_text(open_proc_file(&dir, "status")?, 64 * 1024)?;
    let four = |k: &str| -> Result<[u32; 4]> {
        status_field(&status, k)?
            .split_ascii_whitespace()
            .map(|w| w.parse::<u32>().map_err(bind))
            .collect::<Result<Vec<_>>>()?
            .try_into()
            .map_err(bind)
    };
    if start != start_exp || four("Uid:")? != [ids.0; 4] || four("Gid:")? != [ids.1; 4] {
        return Err(Refusal::Binding);
    }
    let exe = File::from(
        fs::openat(&dir, "exe", OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).map_err(bind)?,
    );
    let image = file_id(&fs::fstat(&exe).map_err(bind)?);
    let nss = [
        read_ns(&dir, "ns/pid")?,
        read_ns(&dir, "ns/user")?,
        read_ns(&dir, "ns/cgroup")?,
        read_ns(&dir, "ns/mnt")?,
    ];
    pidfd_live(pidfd)?
        .then_some((pid, start, image, nss))
        .ok_or(Refusal::Binding)
}
