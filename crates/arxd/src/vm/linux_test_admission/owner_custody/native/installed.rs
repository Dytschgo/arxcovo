//! Installed production producers for the actor issuer (alignment §4.7).
//!
//! [`ServiceAuthority`] reads the `LiveAuthorityGrant` and per-attempt child bindings from the
//! service over a **dedicated** socket (one reader per protocol, separate from the request
//! channel). Every exchange re-verifies that both sockets still reach the same live peer
//! process, binds a fresh challenge, reads one fixed-size reply under a deadline and refuses
//! trailing bytes. [`ProcChildProducers`] observes the child through procfs and its leaf
//! through the held cgroup2 root; the KVM VM fd is matched by its anon-inode link.
#![forbid(unsafe_code)]

use std::{
    ffi::CStr,
    fs::File,
    io::{Read, Write},
    os::{fd::AsFd, unix::net::UnixStream},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{self as rfs, Mode, OFlags},
    net::sockopt,
};

use super::{
    super::{FileIdentity, Id, Refusal, Result},
    AttemptKey, PROC_OPEN_RO,
    child::{ChildAuthorityProducers, IndependentChildEvidence},
    open_proc_file, parse_proc_stat, read_text,
    scope::{LiveAuthorityGrant, LiveAuthoritySource, birth_id},
};

#[cfg(test)]
mod tests;

const MAGIC: &[u8; 8] = b"ARXAUTH1";
const VERB_GRANT: u8 = 1;
const VERB_CHILD: u8 = 2;
const REQUEST_LEN: usize = 33;
const PAYLOAD_LEN: usize = 152;
const REPLY_LEN: usize = 8 + 1 + 16 + PAYLOAD_LEN;
const DEADLINE: Duration = Duration::from_secs(2);
const KVM_VM_LINK: &str = "anon_inode:kvm-vm";
const MAX_FDS: usize = 4_096;
const TEXT_LIMIT: u64 = 4_096;
const DIR_RO: OFlags = PROC_OPEN_RO.union(OFlags::DIRECTORY);
/// The only KVM API version a child binding may attest (`child.rs` `REQUIRED_KVM_API`).
const KVM_API: u32 = 12;

/// Service-attested binding of one spawn attempt (from the protected guest journal).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ChildBinding {
    pub(super) operation: Id,
    pub(super) kvm_api: u32,
    pub(super) policy_generation: u64,
    pub(super) workload_policy: [u8; 32],
}

struct Channel {
    authority: Mutex<UnixStream>,
    request: UnixStream,
    /// ADR 0101 A: `SO_PASSCRED`, the registered binding and per-exchange retirement.
    link: crate::service::linux_test_installed::peer::registered::ChannelLink,
}

/// Dedicated verified authority channel to the service.
#[derive(Clone)]
pub(super) struct ServiceAuthority(Arc<Channel>);

impl ServiceAuthority {
    /// `authority` must be a distinct socket from the request channel `request`, reaching the
    /// same peer process; both are re-checked on every exchange.
    pub(super) fn connect(authority: &UnixStream, request: &UnixStream) -> Result<Self> {
        let id = |s: &UnixStream| rfs::fstat(s).map(|st| (st.st_dev, st.st_ino)).map_err(deny);
        if id(authority)? == id(request)? {
            return Err(Refusal::Binding);
        }
        let authority = authority.try_clone().map_err(deny)?;
        authority.set_read_timeout(Some(DEADLINE)).map_err(deny)?;
        authority.set_write_timeout(Some(DEADLINE)).map_err(deny)?;
        same_live_peer(&authority, request)?;
        let link = crate::service::linux_test_installed::peer::registered::ChannelLink::bind(
            &authority, request,
        )
        .map_err(deny)?;
        Ok(Self(Arc::new(Channel {
            authority: Mutex::new(authority),
            request: request.try_clone().map_err(deny)?,
            link,
        })))
    }

    fn exchange(&self, verb: u8, arg: Id) -> Result<[u8; PAYLOAD_LEN]> {
        let channel = &*self.0;
        // One absolute cutoff, captured before the mutex wait; the wait itself is bounded.
        let pending = channel.link.begin(verb, arg).map_err(deny)?;
        let socket = loop {
            match channel.authority.try_lock() {
                Ok(socket) => break socket,
                Err(std::sync::TryLockError::WouldBlock) => pending.wait().map_err(deny)?,
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    let _held = PoisonError::into_inner(poisoned);
                    return Err(deny(pending.retire()));
                }
            }
        };
        // Declared after the guard: a failure retires the channel before the mutex unlocks.
        let armed = pending.arm(&socket, &channel.request).map_err(deny)?;
        same_live_peer(&socket, &channel.request)?;
        let mut challenge = [0; 16];
        getrandom::fill(&mut challenge).map_err(deny)?;
        let mut request = [0; REQUEST_LEN];
        request[0] = verb;
        request[1..17].copy_from_slice(&challenge);
        request[17..].copy_from_slice(&arg);
        let mut wire = armed.wire();
        wire.write_all(&request).map_err(deny)?;
        let mut reply = [0; REPLY_LEN];
        wire.read_exact(&mut reply).map_err(deny)?;
        let mut fds = [PollFd::new(&*socket, PollFlags::IN)];
        let trailing = poll(&mut fds, Some(&Timespec::default())).map_err(deny)? != 0;
        same_live_peer(&socket, &channel.request)?;
        if trailing || &reply[..8] != MAGIC || reply[8] != verb || reply[9..25] != challenge {
            return Err(Refusal::Binding);
        }
        let payload: [u8; PAYLOAD_LEN] = reply[25..].try_into().map_err(deny)?;
        match armed.complete(&channel.request, &payload) {
            Ok(()) => Ok(payload),
            Err(crate::service::linux_test_installed::peer::PayloadFault::Child) => {
                Err(Refusal::Child)
            }
            Err(crate::service::linux_test_installed::peer::PayloadFault::Binding) => {
                Err(Refusal::Binding)
            }
        }
    }

    pub(super) fn child_binding(&self, attempt: Id) -> Result<ChildBinding> {
        if attempt == [0; 16] {
            return Err(Refusal::Child);
        }
        let p = self.exchange(VERB_CHILD, attempt)?;
        let binding = ChildBinding {
            operation: id_at(&p, 0),
            kvm_api: u32::from_le_bytes(p[16..20].try_into().map_err(deny)?),
            policy_generation: u64::from_le_bytes(p[20..28].try_into().map_err(deny)?),
            workload_policy: p[28..60].try_into().map_err(deny)?,
        };
        let ok = binding.operation != [0; 16]
            && binding.kvm_api == KVM_API
            && binding.policy_generation != 0
            && binding.workload_policy != [0; 32]
            && p[60..].iter().all(|b| *b == 0);
        ok.then_some(binding).ok_or(Refusal::Child)
    }
}

impl LiveAuthoritySource for ServiceAuthority {
    fn current_grant(&self) -> Result<LiveAuthorityGrant> {
        let p = self.exchange(VERB_GRANT, [0; 16])?;
        let grant = LiveAuthorityGrant {
            epochs: (id_at(&p, 0), id_at(&p, 16), id_at(&p, 32)),
            invocations: (id_at(&p, 48), id_at(&p, 64)),
            owner_tags: (id_at(&p, 80), id_at(&p, 96)),
            policy_generation: u64::from_le_bytes(p[112..120].try_into().map_err(deny)?),
            workload_policy: p[120..152].try_into().map_err(deny)?,
        };
        let ids = [
            grant.epochs.0,
            grant.epochs.1,
            grant.epochs.2,
            grant.invocations.0,
            grant.invocations.1,
            grant.owner_tags.0,
            grant.owner_tags.1,
        ];
        let ok = ids.iter().all(|id| *id != [0; 16])
            && grant.invocations.0 != grant.invocations.1
            && grant.policy_generation != 0
            && grant.workload_policy != [0; 32];
        ok.then_some(grant).ok_or(Refusal::Binding)
    }
}

/// Child authority from procfs, the held cgroup2 root, the child's fd table and the
/// service-attested attempt binding.
pub(super) struct ProcChildProducers {
    procfs: File,
    cgroup_root: File,
    authority: ServiceAuthority,
    kvm_link: &'static str,
}

impl ProcChildProducers {
    pub(super) fn open(procfs: File, authority: ServiceAuthority) -> Result<Self> {
        let cgroup_root = open_dir(rfs::CWD, "/sys/fs/cgroup")?;
        let fs_type = rfs::fstatfs(&cgroup_root).map_err(deny)?.f_type;
        if fs_type != libc::CGROUP2_SUPER_MAGIC {
            return Err(Refusal::Binding);
        }
        Ok(Self::with_roots(
            procfs,
            cgroup_root,
            authority,
            KVM_VM_LINK,
        ))
    }

    fn with_roots(
        procfs: File,
        cgroup_root: File,
        authority: ServiceAuthority,
        kvm_link: &'static str,
    ) -> Self {
        Self {
            procfs,
            cgroup_root,
            authority,
            kvm_link,
        }
    }

    fn leaf(&self, cgroup: &str) -> Result<FileIdentity> {
        let mut lines = cgroup.lines();
        let (Some(line), None) = (lines.next(), lines.next()) else {
            return Err(Refusal::Child);
        };
        let path = line.strip_prefix("0::/").ok_or(Refusal::Child)?;
        let mut dir = self.cgroup_root.try_clone().map_err(child)?;
        for component in path.split('/').filter(|c| !c.is_empty()) {
            if component == ".." || component == "." {
                return Err(Refusal::Child);
            }
            dir = open_path_dir(&dir, component)?;
        }
        let st = rfs::fstat(&dir).map_err(child)?;
        Ok(FileIdentity {
            volume: st.st_dev,
            file: u128::from(st.st_ino).to_le_bytes(),
        })
    }

    fn holds_kvm_vm(&self, proc_dir: &File) -> Result<bool> {
        let fd_dir = open_dir(proc_dir, "fd")?;
        let mut entries = rfs::Dir::read_from(&fd_dir).map_err(child)?;
        let mut seen = 0_usize;
        while let Some(entry) = entries.read() {
            let entry = entry.map_err(child)?;
            seen += 1;
            if seen > MAX_FDS + 2 {
                return Err(Refusal::Child);
            }
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            if link_is(&fd_dir, name, self.kvm_link)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl ChildAuthorityProducers for ProcChildProducers {
    fn observe_independent(
        &self,
        key: AttemptKey,
        child_birth: Id,
        pid: u32,
    ) -> Result<IndependentChildEvidence> {
        let dir = open_dir(&self.procfs, &pid.to_string())?;
        let started = || -> Result<u64> {
            let text = read_text(open_proc_file(&dir, "stat")?, TEXT_LIMIT)?;
            Ok(parse_proc_stat(&text).map_err(child)?.1)
        };
        let before = started()?;
        if birth_id(pid, before) != child_birth {
            return Err(Refusal::Child);
        }
        let cgroup = read_text(open_proc_file(&dir, "cgroup")?, TEXT_LIMIT).map_err(child)?;
        let earliest_leaf = self.leaf(&cgroup)?;
        let kvm = self.holds_kvm_vm(&dir)?;
        if !kvm || started()? != before {
            return Err(Refusal::Child);
        }
        let binding = self.authority.child_binding(key.spawn_attempt_id())?;
        Ok(IndependentChildEvidence {
            earliest_leaf,
            boot_operation: binding.operation,
            kvm_api: binding.kvm_api,
            kvm_birth: child_birth,
            workload_policy: binding.workload_policy,
            policy_generation: binding.policy_generation,
        })
    }
}

/// Both sockets are open, not hung up, and reach the same peer process and credentials.
fn same_live_peer(authority: &UnixStream, request: &UnixStream) -> Result<()> {
    let creds = |s: &UnixStream| {
        let fl = PollFlags::RDHUP | PollFlags::HUP | PollFlags::ERR;
        let mut fds = [PollFd::from_borrowed_fd(s.as_fd(), fl)];
        let hung = poll(&mut fds, Some(&Timespec::default())).map_err(deny)? != 0
            && !fds[0].revents().is_empty();
        let c = sockopt::socket_peercred(s).map_err(deny)?;
        (!hung)
            .then_some((c.pid, c.uid, c.gid))
            .ok_or(Refusal::Binding)
    };
    (creds(authority)? == creds(request)?)
        .then_some(())
        .ok_or(Refusal::Binding)
}

fn link_is(dir: &File, name: &CStr, expected: &str) -> Result<bool> {
    let target = rfs::readlinkat(dir, name, Vec::new()).map_err(child)?;
    Ok(target.as_bytes() == expected.as_bytes())
}

// ADR 0101 D2-2 leaves root's actor directory search-only. The walk needs only
// lookup and fstat, and openat2 rejects O_NONBLOCK with O_PATH.
fn open_path_dir(dir: &File, name: &str) -> Result<File> {
    rfs::openat2(
        dir,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        rfs::ResolveFlags::BENEATH | rfs::ResolveFlags::NO_SYMLINKS,
    )
    .map(File::from)
    .map_err(child)
}

fn open_dir<Fd: AsFd>(dir: Fd, name: &str) -> Result<File> {
    rfs::openat(dir, name, DIR_RO, Mode::empty())
        .map(File::from)
        .map_err(child)
}

fn id_at(payload: &[u8; PAYLOAD_LEN], at: usize) -> Id {
    let mut id = [0; 16];
    id.copy_from_slice(&payload[at..at + 16]);
    id
}

fn deny<E>(_: E) -> Refusal {
    Refusal::Binding
}

fn child<E>(_: E) -> Refusal {
    Refusal::Child
}
