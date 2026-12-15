//! Guest birth inputs held by the native fence: the original leaf (held
//! parent and leaf with a sticky foreign latch), the bounded membership
//! classifier, the two QEMU output drains and the gated bootstrap spawn.
#![forbid(unsafe_code)]

use std::{
    ffi::CString,
    fs::File,
    io::{self, Read},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use rustix::{
    fs::{self as rfs, Mode, OFlags},
    process::{Gid, Pid, Uid, getpid},
};

use super::super::{
    Binding, Check, ChildCustody, FileIdentity, Id, Owner, Refusal, Result,
    owner_custody::{AttemptKey, ChildToken, SpawnPolicy},
};
use super::{
    AttemptTransition, GuestChild, NativeLinuxFence, RequestScope,
    fence::{GuestEntry, Placement, Spawner},
};
use crate::vm::{
    linux_bootstrap::{
        channel::{BootstrapChannel, OwnerIds, Session, Wait},
        manifest::{GuestPins, Manifest, native::object_id},
        native::Enrollment,
        wire,
    },
    linux_cgroup_spawn::{
        Access, RemapEntry, RemapPlan, SpawnOutcome,
        native::{self as cgn, Child as Spawned, PreparedExec, UncertainSpawn},
    },
};

#[cfg(test)]
pub(super) mod tests;

const PROCS_LIMIT: usize = 4096;
const KEYED_LIMIT: usize = 1024;
const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);
const DENY: Refusal = Refusal::CleanupUnconfirmed;
const SETUP_BOUND: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(5);

/// Two bounded QEMU output drains; content is discarded, never evidence.
/// Each thread sets its `done` flag after EOF, immediately before returning.
pub(super) struct GuestPipes(Vec<(Arc<AtomicBool>, Option<JoinHandle<()>>)>);

impl GuestPipes {
    pub(super) fn start(stdout: OwnedFd, stderr: OwnedFd) -> io::Result<Self> {
        let mut drains = Vec::with_capacity(2);
        for (fd, name) in [(stdout, "arx-guest-out"), (stderr, "arx-guest-err")] {
            let done = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&done);
            let thread = std::thread::Builder::new().name(name.into());
            let handle = thread.spawn(move || drain(File::from(fd), &flag))?;
            drains.push((done, Some(handle)));
        }
        Ok(Self(drains))
    }

    /// Joins both drains once each has finished, polling until `until`.
    pub(super) fn join(&mut self, until: Instant) -> Result<u8> {
        while !self.0.iter().all(|(done, _)| done.load(Ordering::Acquire)) {
            if Instant::now() >= until {
                return Err(DENY);
            }
            std::thread::sleep(POLL);
        }
        for (_, handle) in &mut self.0 {
            if let Some(handle) = handle.take() {
                handle.join().map_err(|_| DENY)?;
            }
        }
        u8::try_from(self.0.len()).map_err(|_| DENY)
    }
}

fn drain(mut pipe: File, done: &AtomicBool) {
    let mut buffer = [0_u8; 4096];
    loop {
        match pipe.read(&mut buffer) {
            Ok(0) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Ok(_) => {}
            Err(_) => break,
        }
    }
    done.store(true, Ordering::Release);
}

/// Held media for the guest manifest, in role order.
pub(in crate::vm) struct GuestMedia {
    pub(in crate::vm) qemu: OwnedFd,
    pub(in crate::vm) code: OwnedFd,
    pub(in crate::vm) seed: OwnedFd,
    pub(in crate::vm) disk: OwnedFd,
    pub(in crate::vm) vars: OwnedFd,
    pub(in crate::vm) golden: Option<OwnedFd>,
}

/// The fixed role inputs of one guest birth. The launcher image and its
/// arguments come from the installed plan, never from a request.
pub(super) struct BirthPlan<'a> {
    pub(super) launcher: BorrowedFd<'a>,
    pub(super) launcher_argv: Vec<CString>,
    pub(super) wire: wire::Binding,
    pub(super) owner: OwnerIds,
    pub(super) argv: Vec<CString>,
    pub(super) envp: Vec<CString>,
    pub(super) media: GuestMedia,
}

/// Staged before any process exists. `exec` holds the only parent
/// duplicates of the child's endpoint and is dropped right after clone.
pub(super) struct Prepared {
    exec: PreparedExec,
    staged: Staged,
}

/// Everything the actor keeps for one placement; the fence publishes the
/// outcome into its registry before any further fallible step.
pub(super) struct Staged {
    pub(super) channel: BootstrapChannel,
    pub(super) session: Session,
    pub(super) enrollment: Enrollment,
    pub(super) rights: Vec<OwnedFd>,
    pub(super) pipes: GuestPipes,
}

/// Stages the guest manifest, channel, enrollment and drains.
pub(super) fn prepare(plan: BirthPlan<'_>) -> io::Result<Prepared> {
    let BirthPlan {
        launcher,
        launcher_argv,
        wire,
        owner,
        argv,
        envp,
        media,
    } = plan;
    let (channel, child_end, child_cookie) = BootstrapChannel::pair()?;
    let pipe = || io::pipe().map(|(r, w)| (OwnedFd::from(r), OwnedFd::from(w)));
    let ((out_r, out_w), (err_r, err_w)) = (pipe()?, pipe()?);
    let stdin = OwnedFd::from(File::open("/dev/null")?);
    let mut rights = vec![media.qemu, stdin, out_w, err_w, media.code, media.seed];
    rights.extend([media.disk, media.vars].into_iter().chain(media.golden));
    let id = |i: usize| object_id(rights[i].as_fd());
    let pins = GuestPins {
        qemu: id(0)?,
        stdin: id(1)?,
        stdout: id(2)?,
        stderr: id(3)?,
        code: id(4)?,
        seed: id(5)?,
        disk: id(6)?,
        vars: id(7)?,
        golden: rights.get(8).map(|fd| object_id(fd.as_fd())).transpose()?,
    };
    let manifest = Manifest::guest(&pins)?;
    let session = Session::new(manifest.layout(), wire)?;
    let slots = [
        (0, Access::ReadWrite),
        (1, Access::Write),
        (2, Access::Write),
    ];
    let remap = RemapPlan::new(&slots.map(|(destination, access)| RemapEntry {
        destination,
        access,
    }))?;
    let sources = [child_end.as_fd(), rights[2].as_fd(), rights[3].as_fd()];
    let exec = PreparedExec::new(launcher, launcher_argv, vec![], &remap, &sources)?;
    drop(child_end);
    let pipes = GuestPipes::start(out_r, err_r)?;
    let actor: Pid = getpid();
    let enrollment = Enrollment {
        binding: wire,
        manifest,
        actor,
        child_cookie,
        owner,
        argv,
        envp,
    };
    let staged = Staged {
        channel,
        session,
        enrollment,
        rights,
        pipes,
    };
    Ok(Prepared { exec, staged })
}

/// Clones the staged launcher with `spawn` (production: `CLONE_INTO_CGROUP`
/// on the held leaf) and drops the parent's remap duplicates immediately.
pub(super) fn clone_staged(
    prepared: Prepared,
    attempt: Id,
    spawn: impl FnOnce(&PreparedExec, Id) -> SpawnOutcome<Spawned, UncertainSpawn>,
) -> (SpawnOutcome<Spawned, UncertainSpawn>, Staged) {
    let Prepared { exec, staged } = prepared;
    let outcome = spawn(&exec, attempt);
    drop(exec);
    (outcome, staged)
}

/// Bounded classification of one held cgroup leaf directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::vm::linux_test_admission::native) enum LeafMembership {
    Empty,
    Original,
    Foreign(Vec<u8>),
}

/// Bounded membership classifier over a plain held leaf directory: reads
/// `cgroup.stat` descendants, `cgroup.procs` (with an overflow probe), then
/// `cgroup.events` populated. Any anomaly is foreign, never empty.
pub(in crate::vm::linux_test_admission::native) fn classify_leaf(
    dir: BorrowedFd<'_>,
    expected_child: Option<u32>,
) -> Result<LeafMembership> {
    let foreign = |why: &str| Ok(LeafMembership::Foreign(why.as_bytes().to_vec()));
    let stat = read_bounded(dir, "cgroup.stat", KEYED_LIMIT)?;
    match stat.as_deref().map(|s| keyed(s, "nr_descendants")) {
        Some(Some(0)) => {}
        Some(Some(_)) => return foreign("leaf-descendant-cgroup"),
        _ => return foreign("leaf-stat-malformed"),
    }
    let Some(procs) = read_bounded(dir, "cgroup.procs", PROCS_LIMIT)? else {
        return foreign("leaf-procs-overflow");
    };
    let mut members: Vec<u32> = Vec::new();
    for line in procs.lines() {
        match line.parse::<u32>() {
            Ok(pid) if pid != 0 && !members.contains(&pid) => members.push(pid),
            _ => return foreign("leaf-procs-malformed"),
        }
    }
    let events = read_bounded(dir, "cgroup.events", KEYED_LIMIT)?;
    let Some(Some(populated @ 0..=1)) = events.as_deref().map(|e| keyed(e, "populated")) else {
        return foreign("leaf-events-malformed");
    };
    match (members.as_slice(), expected_child, populated) {
        ([], _, 0) => Ok(LeafMembership::Empty),
        ([pid], Some(want), 1) if *pid == want => Ok(LeafMembership::Original),
        ([], _, _) => foreign("leaf-populated-without-member"),
        _ => foreign("leaf-foreign-member"),
    }
}

/// `None` when the file exceeds `limit` bytes or is not UTF-8.
fn read_bounded(dir: BorrowedFd<'_>, name: &str, limit: usize) -> Result<Option<String>> {
    let fd = rfs::openat(dir, name, READ_FLAGS, Mode::empty()).map_err(|_| DENY)?;
    let mut bytes = Vec::new();
    let cap = u64::try_from(limit).map_err(|_| DENY)? + 1;
    File::from(fd)
        .take(cap)
        .read_to_end(&mut bytes)
        .map_err(|_| DENY)?;
    Ok((bytes.len() <= limit)
        .then(|| String::from_utf8(bytes).ok())
        .flatten())
}

/// One well-formed `key value` line per key; duplicates or junk refuse.
fn keyed(text: &str, key: &str) -> Option<u64> {
    let mut seen: Vec<&str> = Vec::new();
    let mut found = None;
    for line in text.lines() {
        let mut parts = line.split(' ');
        let (Some(k), Some(v), None) = (parts.next(), parts.next(), parts.next()) else {
            return None;
        };
        let value = v.parse::<u64>().ok()?;
        if k.is_empty() || seen.contains(&k) {
            return None;
        }
        seen.push(k);
        found = if k == key { Some(value) } else { found };
    }
    found
}

impl NativeLinuxFence {
    pub(super) fn place(&mut self, binding: &Binding) -> Result<GuestChild> {
        let request = self.open_request()?;
        let entry = self.entry()?;
        let mut e = entry.lock().map_err(|_| Refusal::Child)?;
        if *e.binding != *binding || !matches!(e.placement, Placement::Unplaced) {
            return Err(Refusal::Child);
        }
        let key = e.key();
        let media = self.parts.producers.media()?;
        let watchdog = self.parts.producers.watchdog(binding)?;
        let (launcher, launcher_argv) = media.launcher(binding)?;
        let plan = BirthPlan {
            launcher: launcher.as_fd(),
            launcher_argv,
            wire: wire_binding(binding, key),
            owner: owner_ids(binding.owner),
            argv: c_strings(&binding.plan.arguments(&binding.peak, &binding.assets)?)?,
            envp: Vec::new(),
            media: media.birth_media(binding)?,
        };
        let prepared = prepare(plan).map_err(|_| Refusal::Child)?;
        watchdog.arm(binding.validity.deadline(Check::Running))?;
        e.watchdog = Some(watchdog);
        self.commit(&mut e, AttemptTransition::LeafConfigured)?;
        self.commit(&mut e, AttemptTransition::SpawnIntent)?;
        let attempt = key.spawn_attempt_id();
        let (outcome, staged) = match self.spawner {
            Spawner::Cgroup => {
                let leaf = e.leaf.placement().map_err(|_| Refusal::Child)?;
                clone_staged(prepared, attempt, |x, a| cgn::spawn(&leaf, x, a))
            }
            #[cfg(test)]
            Spawner::PidfdOnly => clone_staged(prepared, attempt, cgn::spawn_pidfd_only),
        };
        // Publish before any further fallible step.
        e.placement = match outcome {
            SpawnOutcome::Created(child) => Placement::Unregistered(child),
            SpawnOutcome::Unknown(uncertain) => Placement::Uncertain(uncertain),
            SpawnOutcome::NeverCreated { .. } => Placement::NeverCreated,
        };
        self.finish_birth(&mut e, staged, binding, &launcher, &request)
    }

    fn finish_birth(
        &self,
        e: &mut GuestEntry,
        staged: Staged,
        binding: &Binding,
        launcher: &File,
        request: &RequestScope,
    ) -> Result<GuestChild> {
        let Staged {
            channel,
            session,
            enrollment,
            rights,
            pipes,
        } = staged;
        e.pipes = Some(pipes);
        // Fallible inputs first: once the spawned child leaves `placement`, only
        // the issuer registration or a restore may follow.
        let st = rustix::fs::fstat(launcher).map_err(|_| Refusal::Child)?;
        let child = match std::mem::replace(&mut e.placement, Placement::Unplaced) {
            Placement::Unregistered(child) => child,
            other => {
                let uncertain = matches!(other, Placement::Uncertain(_));
                e.placement = other;
                if uncertain {
                    let _ = self.commit(e, AttemptTransition::BirthUncertain(None));
                    return Err(Refusal::CleanupUnconfirmed);
                }
                return Err(Refusal::Child);
            }
        };
        let cancelled = || request.cancel.is_cancelled();
        let until = request.deadline.min(Instant::now() + SETUP_BOUND);
        let wait = Wait::new(until, &cancelled);
        let borrowed: Vec<_> = rights.iter().map(AsFd::as_fd).collect();
        let setup = channel.send_setup_owned(session, &child, enrollment.owner, &borrowed, &wait);
        drop(borrowed);
        drop(rights);
        let policy = SpawnPolicy {
            expected_exe: FileIdentity {
                volume: st.st_dev,
                file: u128::from(st.st_ino).to_le_bytes(),
            },
            expected_cgroup_path: &e.cgroup_path,
        };
        let Ok(pid) = u32::try_from(child.pid().as_raw_nonzero().get()) else {
            e.placement = Placement::Unregistered(child);
            return Err(Refusal::Child);
        };
        let registered = match self.entered() {
            Ok(_op) => self
                .parts
                .issuer
                .register_spawned_child(binding, child, policy),
            Err(reason) => Err((reason, child)),
        };
        let token: ChildToken = match registered {
            Ok(token) => token,
            Err((reason, child)) => {
                e.placement = Placement::Unregistered(child);
                return Err(reason);
            }
        };
        let identity = token.identity();
        e.placement = Placement::Registered { identity, pid };
        self.commit(e, AttemptTransition::BirthRecorded(identity))?;
        let ready = setup
            .and_then(|s| s.receive_ready(&wait))
            .map_err(|_| Refusal::Child)?;
        e.go = Some(ready);
        self.commit(e, AttemptTransition::Ready)?;
        Ok(GuestChild::new(e.key(), identity))
    }
}

fn wire_binding(b: &Binding, key: AttemptKey) -> wire::Binding {
    let mut generation = [0; 8];
    generation.copy_from_slice(&b.subject.generation[..8]);
    wire::Binding {
        role: wire::Role::Guest,
        attempt: key.spawn_attempt_id(),
        challenge: b.subject.boot_nonce,
        generation: u64::from_le_bytes(generation),
        plan_digest: b.recipe.digest,
    }
}

fn owner_ids(owner: Owner) -> OwnerIds {
    let (uid, gid) = (Uid::from_raw(owner.uid), Gid::from_raw(owner.primary_gid));
    OwnerIds { uid, gid }
}

fn c_strings(args: &[String]) -> Result<Vec<CString>> {
    let c = |a: &String| CString::new(a.as_str()).map_err(|_| Refusal::Binding);
    args.iter().map(c).collect()
}
