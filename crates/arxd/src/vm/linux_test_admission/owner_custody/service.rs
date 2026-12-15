//! The B2 service witness (ADR 0100 Decision 3, D2-2 PR D): the supervisor's own
//! [`ScopeWitness`] over one accepted actor session. **Unverified on real hardware.**
//!
//! [`ServiceScopeProbe`] is built only from an [`ActorSession`] a join assembled. Its
//! expected scope independently reopens the root-owned `0440` `owner-enrollment.v1` under
//! the held installed root (no symlink, a single link, on the root's mount, exactly the
//! enrolled-UID ACL, 364 bytes, the pinned named inode and exactly the published bytes) and
//! decodes it with the record writer's own decoder; the grant the responder served must be
//! that record's. Its observed scope comes from the original live roles only: the request
//! lane's `SO_PEERCRED` and the original accept-time actor pidfd (never a PID reopen),
//! the pair's authenticated registration for the actor's birth, image and launch ID, and
//! the service's **own** process (`/proc/self`, its `INVOCATION_ID`, the boot ID) — never
//! another UID's procfs. The enrolled installation and principal must be the route's.
//! The live sample is taken again afterwards; any change refuses.
//!
//! Honesty boundary: the enrollment and issuer epochs, owner tags, policy and writer epoch
//! are sourced from the record (expected) and from the grant derived in memory at
//! publication (observed); both are the supervisor's own values, never request values.
#![forbid(unsafe_code)]

use super::{FileIdentity, Invocation, Owner, Refusal, Result, ScopeIdentity, ScopeWitness};
use crate::service::linux_test_installed::{
    ActorSession,
    actor::{ENROLLMENT_FILE, ENROLLMENT_LEN, EnrollmentRecord, RecordInvocation, birth_id},
    peer::{
        AUTH_PAYLOAD,
        registered::{PairFacts, socket_live},
    },
    record_acl,
};
use arxcovo_b1::{net, protocol};
use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags, StatxFlags},
    net::sockopt,
};
use std::{
    fs::File,
    io::Read,
    os::fd::{AsFd, BorrowedFd},
};

const ACCESS: &str = "system.posix_acl_access";
const TEXT_MAX: u64 = 8192;
const NAMESPACES: [&str; 4] = ["pid", "user", "cgroup", "mnt"];

fn bind<E>(_: E) -> Refusal {
    Refusal::Binding
}

fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(Refusal::Binding)
}

fn ino(ino: u64) -> [u8; 16] {
    u128::from(ino).to_le_bytes()
}

/// The B2 witness over one joined, not yet published, actor session.
pub(super) struct ServiceScopeProbe<'a, 'c> {
    session: &'a ActorSession<'c>,
    #[cfg(test)]
    second: fn(Live) -> Live,
}

impl<'a, 'c> ServiceScopeProbe<'a, 'c> {
    /// Refuses a session no join assembled (it has no published P2 facts).
    pub(super) fn new(session: &'a ActorSession<'c>) -> Result<Self> {
        session.registered().map_err(bind)?;
        Ok(Self {
            session,
            #[cfg(test)]
            second: std::convert::identity,
        })
    }
}

impl ScopeWitness for ServiceScopeProbe<'_, '_> {
    fn enrollment(&self) -> Result<ScopeIdentity> {
        let s = self.session;
        let record = reopen_record(
            s.installed_root().map_err(bind)?,
            s.enrollment_pin().map_err(bind)?,
            s.enrollment_record().map_err(bind)?,
            s.owner().map_err(bind)?,
        )?;
        require(record.grant() == *s.grant().map_err(bind)?)?;
        Ok(record_scope(&record))
    }

    fn observe_invocations(&self) -> Result<ScopeIdentity> {
        let s = self.session;
        let before = Live::sample(s)?;
        let (installation, principal) = s.enrolled().map_err(bind)?;
        let (stage, enrolled_principal) = s.stage().map_err(bind)?;
        require(installation == stage && principal == enrolled_principal)?;
        let published =
            EnrollmentRecord::decode(s.enrollment_record().map_err(bind)?).map_err(bind)?;
        let own = Own::sample()?;
        let scope = observed_scope(
            &own,
            &s.registered().map_err(bind)?,
            s.owner().map_err(bind)?,
            published.service_ids,
            before,
            s.grant().map_err(bind)?,
        )?;
        let after = Live::sample(s)?;
        #[cfg(test)]
        let after = (self.second)(after);
        require(after == before && Own::sample()? == own)?;
        Ok(scope)
    }
}

/// The live roles: the request lane's peer credentials and the original actor pidfd.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Live {
    /// `(pid, uid, gid)` of the connected actor.
    peer: (u32, u32, u32),
    /// The original pidfd's pidfs identity; the task has not exited.
    pidfd: (u64, u64),
}

impl Live {
    fn sample(session: &ActorSession) -> Result<Self> {
        let pidfd = session.pidfd();
        let socket = session.peer_fd().map_err(bind)?;
        require(socket_live(socket) && net::pidfd_live(pidfd))?;
        let pidfd_id = net::pidfd_identity(pidfd).map_err(bind)?;
        let peer = net::peer_pidfd(socket).map_err(bind)?;
        require(net::pidfd_identity(&peer).map_err(bind)? == pidfd_id)?;
        Ok(Self {
            peer: peer_credentials(socket)?,
            pidfd: pidfd_id,
        })
    }
}

fn peer_credentials(socket: BorrowedFd<'_>) -> Result<(u32, u32, u32)> {
    let cred = sockopt::socket_peercred(socket).map_err(bind)?;
    Ok((
        u32::try_from(cred.pid.as_raw_nonzero().get()).map_err(bind)?,
        cred.uid.as_raw(),
        cred.gid.as_raw(),
    ))
}

/// The service's own process: nothing here reads another process's procfs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Own {
    pid: u32,
    start: u64,
    /// `(dev, ino)` of the running image.
    image: (u64, u64),
    ids: (u32, u32),
    invocation: [u8; 16],
    boot: [u8; 16],
    /// `pid`, `user`, `cgroup`, `mnt` as `(dev, ino)`.
    namespaces: [(u64, u64); 4],
}

fn text(path: &str) -> Result<String> {
    let mut out = String::new();
    File::open(path)
        .map_err(bind)?
        .take(TEXT_MAX + 1)
        .read_to_string(&mut out)
        .map_err(bind)?;
    require(u64::try_from(out.len()).map_err(bind)? <= TEXT_MAX)?;
    Ok(out)
}

impl Own {
    fn sample() -> Result<Self> {
        let exe = fs::stat("/proc/self/exe").map_err(bind)?;
        let mut namespaces = [(0, 0); 4];
        for (slot, name) in namespaces.iter_mut().zip(NAMESPACES) {
            let st = fs::stat(format!("/proc/self/ns/{name}")).map_err(bind)?;
            *slot = (st.st_dev, st.st_ino);
        }
        let invocation = std::env::var("INVOCATION_ID").map_err(bind)?;
        Ok(Self {
            pid: std::process::id(),
            start: protocol::stat_start_ticks(&text("/proc/self/stat")?).ok_or(Refusal::Binding)?,
            image: (exe.st_dev, exe.st_ino),
            ids: (
                rustix::process::getuid().as_raw(),
                rustix::process::getgid().as_raw(),
            ),
            invocation: protocol::lower_hex(invocation.as_bytes()).ok_or(Refusal::Binding)?,
            boot: protocol::parse_boot_id(text("/proc/sys/kernel/random/boot_id")?.as_bytes())
                .ok_or(Refusal::Binding)?,
            namespaces,
        })
    }
}

/// The grant payload's fields, in `ARXAUTH1` layout order.
struct Grant {
    enrollment: [u8; 16],
    issuer_epoch: [u8; 16],
    writer_epoch: [u8; 16],
    service: [u8; 16],
    actor: [u8; 16],
    peer: [u8; 16],
    session: [u8; 16],
    policy_generation: u64,
    workload_policy: [u8; 32],
}

impl Grant {
    fn decode(p: &[u8; AUTH_PAYLOAD]) -> Result<Self> {
        let id = |at: usize| -> Result<[u8; 16]> { p[at..at + 16].try_into().map_err(bind) };
        Ok(Self {
            enrollment: id(0)?,
            issuer_epoch: id(16)?,
            writer_epoch: id(32)?,
            service: id(48)?,
            actor: id(64)?,
            peer: id(80)?,
            session: id(96)?,
            policy_generation: u64::from_le_bytes(p[112..120].try_into().map_err(bind)?),
            workload_policy: p[120..].try_into().map_err(bind)?,
        })
    }
}

/// The observed scope: the service from its own process, the actor from the live peer
/// and the pair's registration, the epochs and tags from the in-memory grant.
fn observed_scope(
    own: &Own,
    f: &PairFacts,
    owner: (u32, u32),
    service_ids: (u32, u32),
    live: Live,
    grant: &[u8; AUTH_PAYLOAD],
) -> Result<ScopeIdentity> {
    let g = Grant::decode(grant)?;
    let (pid, uid, gid) = live.peer;
    require(
        f.coherent()
            && f.owner == owner
            && (pid, uid, gid) == (f.child.pid, owner.0, owner.1)
            && (own.pid, own.start, own.image)
                == (f.supervisor_pid, f.supervisor_start, f.supervisor_image)
            && own.ids == service_ids
            && own.invocation == f.invocation
            && own.boot == f.boot
            && own.namespaces == f.namespaces
            && (g.service, g.actor) == (f.invocation, f.launch_id),
    )?;
    let image = |(volume, file): (u64, u64)| FileIdentity {
        volume,
        file: ino(file),
    };
    Ok(ScopeIdentity {
        enrollment: g.enrollment,
        issuer_epoch: g.issuer_epoch,
        service: Invocation {
            id: own.invocation,
            process: birth_id(own.pid, own.start),
            image: image(own.image),
        },
        actor: Invocation {
            id: f.launch_id,
            process: birth_id(pid, f.child_start),
            image: image(f.child_image),
        },
        boot: own.boot,
        pid_namespace: ino(own.namespaces[0].1),
        user_namespace: ino(own.namespaces[1].1),
        cgroup_namespace: ino(own.namespaces[2].1),
        mount_namespace: ino(own.namespaces[3].1),
        policy_generation: g.policy_generation,
        workload_policy: g.workload_policy,
        writer_epoch: g.writer_epoch,
        owner: Owner {
            uid,
            primary_gid: gid,
            peer: g.peer,
            session: g.session,
        },
    })
}

/// The expected scope of a decoded record, field for field.
fn record_scope(r: &EnrollmentRecord) -> ScopeIdentity {
    let invocation = |i: &RecordInvocation| Invocation {
        id: i.id,
        process: birth_id(i.pid, i.start_ticks),
        image: FileIdentity {
            volume: i.image.0,
            file: i.image.1,
        },
    };
    let [boot, pid, user, cgroup, mount] = r.namespaces;
    ScopeIdentity {
        enrollment: r.enrollment,
        issuer_epoch: r.issuer_epoch,
        service: invocation(&r.service),
        actor: invocation(&r.actor),
        boot,
        pid_namespace: pid,
        user_namespace: user,
        cgroup_namespace: cgroup,
        mount_namespace: mount,
        policy_generation: r.policy_generation,
        workload_policy: r.workload_policy,
        writer_epoch: r.writer_epoch,
        owner: Owner {
            uid: r.owner.0,
            primary_gid: r.owner.1,
            peer: r.peer,
            session: r.session,
        },
    }
}

fn mount_id(fd: impl AsFd) -> Result<u64> {
    let stx = fs::statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID).map_err(bind)?;
    let ok = StatxFlags::from_bits_retain(stx.stx_mask).contains(StatxFlags::MNT_ID)
        && stx.stx_mnt_id != 0;
    ok.then_some(stx.stx_mnt_id).ok_or(Refusal::Binding)
}

/// Independently reopens `owner-enrollment.v1` under `root` and decodes it: a regular
/// single-link file owned by the record's service IDs, mode `0440`, exactly the enrolled
/// owner's record ACL, on the root's mount, the pinned named inode, exactly the published
/// bytes, recorded for `owner`.
fn reopen_record(
    root: BorrowedFd<'_>,
    pin: BorrowedFd<'_>,
    published: &[u8; ENROLLMENT_LEN],
    owner: (u32, u32),
) -> Result<EnrollmentRecord> {
    let file: File = fs::openat(
        root,
        ENROLLMENT_FILE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(bind)?
    .into();
    let st = fs::fstat(&file).map_err(bind)?;
    #[cfg(not(test))]
    require((st.st_uid, st.st_gid) == (0, 0))?;
    let named = fs::statat(root, ENROLLMENT_FILE, AtFlags::SYMLINK_NOFOLLOW).map_err(bind)?;
    let pinned = fs::fstat(pin).map_err(bind)?;
    let record = EnrollmentRecord::decode(published).map_err(bind)?;
    require(
        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
            && st.st_nlink == 1
            && (st.st_uid, st.st_gid) == record.service_ids
            && st.st_mode & 0o7777 == 0o440
            && usize::try_from(st.st_size).ok() == Some(ENROLLMENT_LEN)
            && (named.st_dev, named.st_ino) == (st.st_dev, st.st_ino)
            && (pinned.st_dev, pinned.st_ino) == (st.st_dev, st.st_ino)
            && record.owner == owner,
    )?;
    require(mount_id(&file)? == mount_id(root)?)?;
    let mut acl = [0; 45];
    let read = fs::fgetxattr(&file, ACCESS, &mut acl[..]).map_err(bind)?;
    require(acl.get(..read) == Some(&record_acl(owner.0)[..]))?;
    let mut bytes = Vec::with_capacity(ENROLLMENT_LEN + 1);
    (&file)
        .take(u64::try_from(ENROLLMENT_LEN + 1).map_err(bind)?)
        .read_to_end(&mut bytes)
        .map_err(bind)?;
    require(bytes[..] == published[..])?;
    let reopened = EnrollmentRecord::decode(&bytes).map_err(bind)?;
    require(reopened == record)?;
    Ok(reopened)
}

#[cfg(test)]
#[path = "service/tests.rs"]
mod tests;
