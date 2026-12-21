//! The supervisor end of the manager's private writer rendezvous.
#![forbid(unsafe_code)]

pub(in crate::vm::linux_storage) mod effect_wire;
#[cfg(test)]
pub(in crate::vm::linux_storage) mod fixture;
mod local_journal;
pub(super) mod manager;
pub(super) mod media;
mod operations;
mod pair;
mod peer;
mod provision;
pub(crate) use provision::p0_entry;
mod resource;
mod restart;
pub(super) use resource::Prepared;
mod responder;
mod stock;
pub(crate) use stock::observer_entry;
mod wire;
mod worker;
pub(crate) use responder::manager_entry;
pub(crate) use worker::writer_entry;

use super::{anchor::anchor_matches, session::Target};
use crate::vm::{
    Id,
    linux_storage::{
        DirectoryIdentity,
        clone::writer::ClaimScope,
        native::{directory_identity, installed::UNCONFIRMED},
    },
};
use anyhow::{Result, ensure};
use effect_wire::{Activation, Context, Effect, Record, Reply, Sequence, Work};
use manager::ManagerPort;
use peer::LivePeer;
use rustix::{
    fs::{self, Mode, OFlags, fcntl_getfl},
    net::{AddressFamily, SocketFlags, SocketType, accept_with, sockopt},
    process::Pid,
};
use std::{
    fs::File,
    io::Read,
    os::fd::{AsFd, OwnedFd},
    sync::Arc,
    time::Instant,
};

/// The protected manager activates only the assignment named by custody.
/// The supervisor treats successful qualification as read-only evidence.
pub(super) trait WriterManager: Send {
    /// Return the pinned rendezvous for the selected scope. Earlier
    /// invocations with unsettled writer custody must remain fenced.
    fn rendezvous(
        &self,
        target: Target,
        recovery: Option<Activation>,
        by: Instant,
    ) -> Result<WriterOffer>;
    fn deactivate(&self, scope: Id, helper: Id, by: Instant) -> Result<()>;
}

/// All the values in an offer come from manager enrollment or its live launch
/// record. In particular, no actor request supplies a PID, socket or anchor.
pub(super) struct WriterOffer {
    pub(super) scope: ClaimScope,
    pub(super) anchor: OwnedFd,
    pub(super) listener: OwnedFd,
    pub(super) cgroup: OwnedFd,
    pub(super) peer: PeerEnrollment,
    manager: Arc<LivePeer>,
}

pub(super) struct PeerEnrollment {
    pub(super) pid: Pid,
    pub(super) start_ticks: u64,
    pub(super) invocation: Id,
    pub(super) cgroup: String,
    pub(super) executable: OwnedFd,
    /// Kernel process observations opened by the enrolled manager. This
    /// lets the two confined peers attest across their distinct UIDs.
    process: Option<peer::ProcessImage>,
}

pub(super) fn qualify(
    offer: WriterOffer,
    target: Target,
    workspace: DirectoryIdentity,
    owner: (u32, u32),
    invocation: Id,
    by: Instant,
) -> Result<WriterLink> {
    let WriterOffer {
        scope,
        anchor,
        listener,
        cgroup,
        peer: enrollment,
        manager,
    } = offer;
    ensure!(scope == target.scope, UNCONFIRMED);
    let anchor_identity = directory_identity(anchor.as_fd()).map_err(|_| UNCONFIRMED)?;
    ensure!(
        anchor_identity.mount == workspace.mount
            && anchor_identity.device == workspace.device
            && anchor_identity.inode != workspace.inode
            && !fcntl_getfl(&anchor)?.intersects(OFlags::PATH | OFlags::ACCMODE)
            && anchor_matches(anchor.as_fd(), workspace.mount, scope)?,
        UNCONFIRMED
    );
    let listener = &listener;
    ensure!(
        sockopt::socket_type(listener)? == SocketType::SEQPACKET
            && sockopt::socket_domain(listener)? == AddressFamily::UNIX
            && sockopt::socket_acceptconn(listener)?
            && fcntl_getfl(listener)?.contains(OFlags::NONBLOCK),
        UNCONFIRMED
    );
    // Enable credential delivery on the listener so packets queued during
    // accept cannot arrive without sender credentials.
    sockopt::set_socket_passcred(listener, true)?;
    let (socket, peer) = accept_enrolled(listener, by, |socket| {
        sockopt::set_socket_passcred(socket, true)?;
        LivePeer::authenticate(socket, &enrollment, owner, Some(scope.gid), None)
    })?;
    require_cgroup(&cgroup, &enrollment.cgroup)?;
    let request = wire::Qualification {
        supervisor: invocation,
        helper: enrollment.invocation,
        scope,
        anchor: anchor_identity,
    };
    wire::exchange(&socket, &peer, &request, by)?;
    manager.check()?;
    Ok(WriterLink {
        socket,
        peer: Arc::new(peer),
        manager,
        cgroup,
        request,
        sequence: Sequence::qualified(),
        failed: false,
    })
}

fn accept_enrolled<T>(
    listener: &OwnedFd,
    by: Instant,
    authenticate: impl Fn(&OwnedFd) -> Result<T>,
) -> Result<(OwnedFd, T)> {
    loop {
        wire::wait(listener, rustix::event::PollFlags::IN, by)?;
        let socket = match accept_with(listener, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK) {
            Ok(socket) => socket,
            Err(
                rustix::io::Errno::AGAIN | rustix::io::Errno::INTR | rustix::io::Errno::CONNABORTED,
            ) => continue,
            Err(error) => return Err(error.into()),
        };
        if let Ok(peer) = authenticate(&socket) {
            ensure!(Instant::now() < by, UNCONFIRMED);
            return Ok((socket, peer));
        }
    }
}

pub(super) struct WriterLink {
    socket: OwnedFd,
    peer: Arc<LivePeer>,
    manager: Arc<LivePeer>,
    cgroup: OwnedFd,
    request: wire::Qualification,
    sequence: Sequence,
    failed: bool,
}

#[derive(Clone)]
pub(super) struct WriterHealth {
    peer: Arc<LivePeer>,
    manager: Arc<LivePeer>,
}

/// A sealed, read-only file checked against the exact effect before transmission.
struct CheckedInput(File);

impl CheckedInput {
    fn for_work(fd: OwnedFd, work: &Work, by: Instant) -> Result<Self> {
        let (length, digest) = match work.effect {
            Effect::WriteFlat { length, sha256, .. } => {
                ensure!(
                    length <= crate::vm::linux_storage::native::qualification::MAX_PROBE_BYTES,
                    UNCONFIRMED
                );
                (length, sha256)
            }
            Effect::CreatePreparedLeaf { length, sha256, .. } => (length, sha256),
            _ => return Err(UNCONFIRMED.into()),
        };
        ensure!(
            length > 0 && length <= work.grant.peak.charged_bytes,
            UNCONFIRMED
        );
        operations::validate_sealed(&fd, length)?;
        let file = File::from(fd);
        operations::check_digest(&file, length, digest, by)?;
        Ok(Self(file))
    }
}

impl WriterHealth {
    pub(super) fn check_manager(&self) -> Result<()> {
        self.manager.check()
    }

    pub(super) fn check(&self) -> Result<()> {
        self.peer.check()?;
        self.manager.check()
    }

    /// Test health whose helper and manager are both the live process `pid`.
    #[cfg(test)]
    pub(super) fn of_pid(pid: rustix::process::Pid) -> Result<Self> {
        let pin = || {
            LivePeer::pin(rustix::net::UCred {
                pid,
                uid: rustix::process::getuid(),
                gid: rustix::process::getgid(),
            })
            .map(Arc::new)
        };
        Ok(Self {
            peer: pin()?,
            manager: pin()?,
        })
    }
}

impl WriterLink {
    pub(super) fn invocation(&self) -> Id {
        self.request.helper
    }

    pub(super) fn health(&self) -> WriterHealth {
        WriterHealth {
            peer: Arc::clone(&self.peer),
            manager: Arc::clone(&self.manager),
        }
    }

    pub(super) fn fence(&mut self) {
        self.failed = true;
    }

    pub(super) fn prepare(
        &self,
        manager: &ManagerPort,
        active: Activation,
        allocation: Option<crate::vm::linux_storage::clone::writer::Allocation>,
        by: Instant,
    ) -> Result<Prepared> {
        self.check()?;
        manager.prepare(
            self.request.scope.id,
            self.request.helper,
            active,
            allocation,
            by,
        )
    }

    pub(super) fn activate(
        &self,
        manager: &ManagerPort,
        active: Activation,
        by: Instant,
    ) -> Result<()> {
        self.check()?;
        manager.bind(self.request.scope.id, self.request.helper, active, by)?;
        self.await_ready(active, by)
    }

    pub(super) fn await_ready(&self, active: Activation, by: Instant) -> Result<()> {
        Context {
            qualification: &self.request,
            activation: active,
        }
        .await_ready(&self.socket, &self.peer, by)
    }

    pub(super) fn check(&self) -> Result<()> {
        ensure!(!self.failed, UNCONFIRMED);
        self.peer.check()?;
        self.manager.check()
    }

    pub(super) fn perform(
        &mut self,
        active: Activation,
        work: Work,
        input: Option<OwnedFd>,
        by: Instant,
    ) -> Result<Reply> {
        self.perform_guarded(active, work, input, by, || Ok(()))
    }

    pub(super) fn perform_guarded(
        &mut self,
        active: Activation,
        work: Work,
        input: Option<OwnedFd>,
        by: Instant,
        authorize: impl FnOnce() -> Result<()>,
    ) -> Result<Reply> {
        self.check()?;
        let result = (|| {
            // One frame, whatever multi-step workflow `by` belongs to.
            let by = effect_wire::wire_step_deadline(by)?;
            work.effect.check(active)?;
            ensure!(input.is_some() == work.effect.takes_input(), UNCONFIRMED);
            let input = input
                .map(|fd| CheckedInput::for_work(fd, &work, by))
                .transpose()?;
            let context = Context {
                qualification: &self.request,
                activation: active,
            };
            let sequence = self.sequence.next()?;
            let deadline = effect_wire::deadline(by)?;
            // Re-encoding the same Instant can round to a later wire cutoff.
            let deadline = active
                .cleanup
                .map_or(deadline, |cleanup| deadline.min(cleanup.deadline));
            let operation = work.effect.opcode();
            let record = Record {
                operation,
                deadline,
                sequence,
                body: work,
            };
            wire::send_with_fd(
                &self.socket,
                &context.encode(&record, false)?,
                input.as_ref().map(|checked| checked.0.as_fd()),
                by,
                authorize,
            )?;
            let (reply, _): (Record<Reply>, _) =
                context.receive(&self.socket, &self.peer, true, sequence, by)?;
            ensure!(
                reply.operation == operation
                    && reply.deadline == deadline
                    && record.body.effect.accepts(&reply.body),
                UNCONFIRMED
            );
            self.check()?;
            Ok(reply.body)
        })();
        self.failed |= result.is_err();
        result
    }

    pub(super) fn drain(self, manager: &dyn WriterManager, by: Instant) -> Result<()> {
        let Self {
            socket,
            peer,
            cgroup,
            request,
            ..
        } = self;
        drop(socket);
        manager.deactivate(request.scope.id, request.helper, by)?;
        peer.wait_exited(by)?;
        require_empty(&cgroup)
    }
}

fn require_cgroup(fd: &OwnedFd, name: &str) -> Result<()> {
    let held = fs::fstat(fd)?;
    let named = fs::stat(format!("/sys/fs/cgroup{name}"))?;
    ensure!(
        fs::fstatfs(fd)?.f_type == libc::CGROUP2_SUPER_MAGIC
            && fs::FileType::from_raw_mode(held.st_mode) == fs::FileType::Directory
            && (held.st_dev, held.st_ino) == (named.st_dev, named.st_ino),
        UNCONFIRMED
    );
    Ok(())
}

fn require_empty(cgroup: &OwnedFd) -> Result<()> {
    ensure!(
        fs::fstatfs(cgroup)?.f_type == libc::CGROUP2_SUPER_MAGIC,
        UNCONFIRMED
    );
    drained(read_events(cgroup), cgroup)
}

/// The cgroup's `cgroup.events`, at most 256 bytes, read through the held directory.
fn read_events(cgroup: &OwnedFd) -> std::io::Result<String> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let file = File::from(fs::openat(cgroup, c"cgroup.events", flags, Mode::empty())?);
    if fs::fstatfs(&file)?.f_type != libc::CGROUP2_SUPER_MAGIC {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut text = String::new();
    file.take(257).read_to_string(&mut text)?;
    Ok(text)
}

/// One explicit `populated 0`, or the kernel's proof that it removed the held
/// cgroup. Removal races both the events open (`ENOENT`, or `ENODEV` from a
/// deactivated kernfs node) and its read (`ENODEV`). A disappearing events file
/// alone is not proof, and neither is the link count: kernfs keeps `st_nlink`
/// at two or more on a removed directory.
fn drained(events: std::io::Result<String>, cgroup: &OwnedFd) -> Result<()> {
    match events {
        Ok(text) => {
            ensure!(text.len() <= 256 && empty_cgroup(&text), UNCONFIRMED);
            Ok(())
        }
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENODEV)) => {
            require_removed(cgroup)
        }
        Err(error) => Err(error.into()),
    }
}

/// `rmdir` marks the directory's inode dead (`S_DEAD`), and `getdents64` on any
/// descriptor of a dead directory fails with exactly `ENOENT`, whatever its
/// offset. Every other result refuses: a live directory, even an empty one,
/// lists at least `.` and `..`; an `O_PATH` descriptor fails with `EBADF`.
fn require_removed(directory: &OwnedFd) -> Result<()> {
    // The offset is shared with every duplicate of this descriptor.
    fs::seek(directory, fs::SeekFrom::Start(0))?;
    let mut buffer = [std::mem::MaybeUninit::uninit(); 4096];
    match fs::RawDir::new(directory, &mut buffer).next() {
        Some(Err(rustix::io::Errno::NOENT)) => Ok(()),
        _ => Err(UNCONFIRMED.into()),
    }
}

fn empty_cgroup(text: &str) -> bool {
    text.lines()
        .filter_map(|line| line.strip_prefix("populated "))
        .eq(["0"])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    fn directory(path: &std::path::Path) -> OwnedFd {
        fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }

    #[test]
    fn only_a_kernel_removed_directory_proves_a_vanished_cgroup_drained() {
        let temp = tempfile::tempdir().unwrap();
        let removed = temp.path().join("removed");
        std::fs::create_dir(&removed).unwrap();
        let held = directory(&removed);
        let live = directory(temp.path());
        std::fs::create_dir(temp.path().join("empty")).unwrap();
        let empty = directory(&temp.path().join("empty"));
        // Live directories without `cgroup.events` refuse, empty or not.
        assert!(require_removed(&live).is_err());
        assert!(require_removed(&empty).is_err());
        std::fs::remove_dir(&removed).unwrap();
        // The removed directory keeps its descriptor, and the kernel proves it dead.
        require_removed(&held).unwrap();
        // A second look at any offset keeps proving it.
        require_removed(&held).unwrap();
        // A renamed directory is still live.
        std::fs::rename(temp.path().join("empty"), temp.path().join("moved")).unwrap();
        assert!(require_removed(&empty).is_err());
        let path = fs::open(
            temp.path(),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        assert!(require_removed(&path).is_err());

        // Both vanishing errors, from the open or the read, defer to that proof.
        for errno in [libc::ENOENT, libc::ENODEV] {
            drained(Err(Error::from_raw_os_error(errno)), &held).unwrap();
            assert!(drained(Err(Error::from_raw_os_error(errno)), &live).is_err());
            assert!(drained(Err(Error::from_raw_os_error(errno)), &empty).is_err());
        }
        // Any other failure refuses even for a removed directory.
        for error in [
            Error::from_raw_os_error(libc::EIO),
            Error::from_raw_os_error(libc::EACCES),
            ErrorKind::InvalidData.into(),
        ] {
            assert!(drained(Err(error), &held).is_err());
        }
        drained(Ok("populated 0\nfrozen 0\n".into()), &live).unwrap();
        assert!(drained(Ok("populated 1\nfrozen 0\n".into()), &held).is_err());
    }

    #[test]
    fn a_live_cgroup_without_one_empty_observation_refuses() {
        // A tmpfs or ext4 directory is not a cgroup.
        let temp = tempfile::tempdir().unwrap();
        assert!(require_empty(&directory(temp.path())).is_err());
        // The cgroup2 root has no `cgroup.events`, yet it is live: refused, never
        // mistaken for a removed cgroup. Off cgroup2 the magic check refuses.
        if let Ok(root) = fs::open(
            "/sys/fs/cgroup",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            assert!(require_empty(&root).is_err());
        }
    }

    #[test]
    fn drain_requires_one_explicit_empty_cgroup_observation() {
        assert!(empty_cgroup("populated 0\nfrozen 0\n"));
        for sample in [
            "",
            "frozen 0\n",
            "populated 1\n",
            "populated 0\npopulated 1\n",
            "populated 0\npopulated 0\n",
            "populated 0 \n",
        ] {
            assert!(!empty_cgroup(sample), "{sample:?}");
        }
    }
}
