//! Direct-parent child registry, thread/credential inspection and witness.
#![forbid(unsafe_code)]

use std::{fs::File, os::fd::AsFd};

use rustix::fs::{self, Dir, Mode, OFlags};
use sha2::{Digest, Sha256};

use super::{
    super::{
        super::{Binding, BootSubject, ChildCustody, Cpus, FileIdentity, Id, Refusal, Result},
        ChildEvidence, ChildWitness, Credentials, InstalledOwnerScope, ScopeIdentity,
    },
    open_proc_file, parse_proc_stat, read_ns, read_text,
    scope::{birth_id, pidfd_live},
    status_field,
};
use crate::vm::linux_cgroup_spawn::{WaitOutcome, native::Child as SpawnedChild};

const THREAD_LIMIT: usize = 256;
const STATUS_LIMIT: u64 = 64 * 1024;
const STAT_LIMIT: u64 = 4096;
const CGROUP_LIMIT: u64 = 4096;
const STABLE_TASK_RETRIES: usize = 3;
const REQUIRED_KVM_API: u32 = 12;
const ATTEMPT_DOMAIN: &[u8] = b"arxcovo.linux-guest-spawn-attempt.v1\0";
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(in crate::vm) struct AttemptKey {
    store: Id,
    operation: Id,
    vm: Id,
    generation: Id,
    boot_nonce: Id,
}

impl AttemptKey {
    pub(in crate::vm) fn from_subject(s: BootSubject) -> Self {
        Self {
            store: s.store,
            operation: s.operation,
            vm: s.vm,
            generation: s.generation,
            boot_nonce: s.boot_nonce,
        }
    }
    pub(in crate::vm) fn spawn_attempt_id(self) -> Id {
        let mut h = Sha256::new();
        h.update(ATTEMPT_DOMAIN);
        let ids = [
            self.store,
            self.operation,
            self.vm,
            self.generation,
            self.boot_nonce,
        ];
        for id in ids {
            h.update(id);
        }
        let mut out = [0; 16];
        out.copy_from_slice(&h.finalize()[..16]);
        out
    }
    pub(super) fn valid(self) -> bool {
        let ids = [
            self.store,
            self.operation,
            self.vm,
            self.generation,
            self.boot_nonce,
        ];
        ids.into_iter().all(|id| id != [0; 16])
    }
}

pub(in crate::vm) struct ChildToken {
    identity: Id,
    key: AttemptKey,
}
impl ChildToken {
    pub(super) fn new(identity: Id, key: AttemptKey) -> Self {
        Self { identity, key }
    }
    pub(in crate::vm) fn attempt_key(&self) -> AttemptKey {
        self.key
    }
}
impl ChildCustody for ChildToken {
    fn identity(&self) -> Id {
        self.identity
    }
}

/// Sealed direct-parent reap receipt (attempt, child, original boot/actor/leaf,
/// terminal outcome); only `InstalledIssuer::wait_and_retire` constructs one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct ChildClosureReceipt(AttemptKey, Id, (Id, Id, u64, Id), WaitOutcome);
pub(in crate::vm) type ReceiptParts = (AttemptKey, Id, (Id, Id, u64, Id), WaitOutcome);
impl ChildClosureReceipt {
    pub(super) fn new(e: &RegisteredChild, outcome: WaitOutcome) -> Self {
        Self(e.key, e.identity, e.origin, outcome)
    }
    #[cfg(test)]
    pub(in crate::vm) const fn fixture(p: ReceiptParts) -> Self {
        Self(p.0, p.1, p.2, p.3)
    }
    pub(in crate::vm) const fn parts(self) -> ReceiptParts {
        (self.0, self.1, self.2, self.3)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct IndependentChildEvidence {
    pub(super) earliest_leaf: FileIdentity,
    pub(super) boot_operation: Id,
    pub(super) kvm_api: u32,
    pub(super) kvm_birth: Id,
    pub(super) workload_policy: [u8; 32],
    pub(super) policy_generation: u64,
}

pub(super) trait ChildAuthorityProducers: Send + Sync {
    fn observe_independent(
        &self,
        key: AttemptKey,
        child_birth: Id,
        pid: u32,
    ) -> Result<IndependentChildEvidence>;
}
pub(super) struct UnavailableChildProducers;
impl ChildAuthorityProducers for UnavailableChildProducers {
    fn observe_independent(
        &self,
        _: AttemptKey,
        _: Id,
        _: u32,
    ) -> Result<IndependentChildEvidence> {
        Err(Refusal::Child)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ThreadSample {
    pub(super) tid: u32,
    pub(super) policy: u32,
    pub(super) credentials: Credentials,
    pub(super) allowed_cpus: Cpus,
    pub(super) nss: [Id; 4],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ChildObservation {
    pub(super) pid: u32,
    pub(super) parent_pid: u32,
    pub(super) start_ticks: u64,
    pub(super) live_before: bool,
    pub(super) live_after: bool,
    pub(super) executable: FileIdentity,
    pub(super) cgroup_path: String,
    pub(super) threads_stable: bool,
    pub(super) threads: Vec<ThreadSample>,
    pub(super) independent: IndependentChildEvidence,
}

pub(super) trait ChildSnapshotSource: Send + Sync {
    fn observe(&self, entry: &RegisteredChild, scope: &ScopeIdentity) -> Result<ChildObservation>;
    fn is_live(&self, entry: &RegisteredChild) -> Result<bool>;
}

pub(super) struct RegisteredChild {
    pub(super) key: AttemptKey,
    pub(super) subject: BootSubject,
    pub(super) identity: Id,
    pub(super) pid: u32,
    pub(super) parent_pid: u32,
    pub(super) start_ticks: u64,
    pub(super) leaf: FileIdentity,
    pub(super) origin: (Id, Id, u64, Id),
    pub(super) expected_exe: FileIdentity,
    pub(super) expected_cgroup_path: String,
    pub(super) allowed_cpus: Cpus,
    pub(super) handle: Option<SpawnedChild>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct SpawnPolicy<'a> {
    pub(in crate::vm) expected_exe: FileIdentity,
    pub(in crate::vm) expected_cgroup_path: &'a str,
}

impl RegisteredChild {
    pub(super) fn from_spawned(
        binding: &Binding,
        child: SpawnedChild,
        procfs: &File,
        policy: SpawnPolicy<'_>,
    ) -> std::result::Result<Self, (Refusal, SpawnedChild)> {
        let (key, s) = (
            AttemptKey::from_subject(binding.subject),
            binding.owner_scope.identity(),
        );
        match inspect_spawned(binding, &child, key, procfs, policy) {
            Ok((pid, parent_pid, start_ticks, leaf)) => Ok(Self {
                key,
                subject: binding.subject,
                identity: birth_id(pid, start_ticks),
                pid,
                parent_pid,
                start_ticks,
                leaf,
                origin: (s.boot, s.actor.id, leaf.volume, leaf.file),
                expected_exe: policy.expected_exe,
                expected_cgroup_path: policy.expected_cgroup_path.to_owned(),
                allowed_cpus: binding.peak.cpus.clone(),
                handle: Some(child),
            }),
            Err(r) => Err((r, child)),
        }
    }
}

fn inspect_spawned(
    binding: &Binding,
    child: &SpawnedChild,
    key: AttemptKey,
    procfs: &File,
    policy: SpawnPolicy<'_>,
) -> Result<(u32, u32, u64, FileIdentity)> {
    let ok = key.valid()
        && child.attempt() != [0; 16]
        && child.attempt() == key.spawn_attempt_id()
        && policy.expected_exe.file != [0; 16]
        && policy.expected_cgroup_path.starts_with('/')
        && pidfd_live(child.pidfd()).map_err(ch)?;
    if !ok {
        return Err(Refusal::Child);
    }
    let pid = u32::try_from(child.pid().as_raw_nonzero().get()).map_err(ch)?;
    let parent = u32::try_from(rustix::process::getpid().as_raw_nonzero().get()).map_err(ch)?;
    let dir = open_dir(procfs, &pid.to_string())?;
    let proc_text = read_text(open_proc_file(&dir, "stat")?, STAT_LIMIT)?;
    let (ppid_seen, born_ticks, _) = parse_proc_stat(&proc_text).map_err(ch)?;
    if ppid_seen != parent || !pidfd_live(child.pidfd()).map_err(ch)? {
        return Err(Refusal::Child);
    }
    let leaf = binding
        .hierarchy
        .scopes()
        .last()
        .ok_or(Refusal::Child)?
        .directory;
    Ok((pid, parent, born_ticks, leaf))
}

pub(super) struct KernelChildSource {
    procfs: File,
    producers: Box<dyn ChildAuthorityProducers>,
}
impl KernelChildSource {
    pub(super) fn new(procfs: File, producers: Box<dyn ChildAuthorityProducers>) -> Self {
        Self { procfs, producers }
    }
}

impl ChildSnapshotSource for KernelChildSource {
    fn observe(&self, entry: &RegisteredChild, _: &ScopeIdentity) -> Result<ChildObservation> {
        let handle = entry.handle.as_ref().ok_or(Refusal::Child)?;
        let live_before = pidfd_live(handle.pidfd()).map_err(ch)?;
        if !live_before {
            return Err(Refusal::Child);
        }
        let dir = open_dir(&self.procfs, &entry.pid.to_string())?;
        let stat = read_text(open_proc_file(&dir, "stat")?, STAT_LIMIT)?;
        let (parent_pid, start_ticks, _) = parse_proc_stat(&stat).map_err(ch)?;
        let fl = OFlags::PATH | OFlags::CLOEXEC;
        let exe = File::from(fs::openat(&dir, "exe", fl, Mode::empty()).map_err(ch)?);
        let st = fs::fstat(&exe).map_err(ch)?;
        let executable = FileIdentity {
            volume: st.st_dev,
            file: u128::from(st.st_ino).to_le_bytes(),
        };
        let cg = read_text(open_proc_file(&dir, "cgroup")?, CGROUP_LIMIT).map_err(ch)?;
        let cgroup_path = parse_cgroup_v2_path(&cg)?;
        let (threads_stable, threads) = read_stable_threads(&dir)?;
        let independent =
            self.producers
                .observe_independent(entry.key, entry.identity, entry.pid)?;
        let live_after = pidfd_live(handle.pidfd()).map_err(ch)?;
        Ok(ChildObservation {
            pid: entry.pid,
            parent_pid,
            start_ticks,
            live_before,
            live_after,
            executable,
            cgroup_path,
            threads_stable,
            threads,
            independent,
        })
    }

    fn is_live(&self, entry: &RegisteredChild) -> Result<bool> {
        entry
            .handle
            .as_ref()
            .map_or(Ok(false), |h| pidfd_live(h.pidfd()).map_err(ch))
    }
}

pub(super) struct RegisteredChildWitness<'a> {
    pub(super) scope: InstalledOwnerScope,
    pub(super) entry: &'a RegisteredChild,
    pub(super) source: &'a dyn ChildSnapshotSource,
}
impl ChildCustody for RegisteredChildWitness<'_> {
    fn identity(&self) -> Id {
        self.entry.identity
    }
}
impl ChildWitness for RegisteredChildWitness<'_> {
    fn observe_owner_child(&self) -> Result<ChildEvidence> {
        let scope_id = self.scope.identity();
        let obs = self.source.observe(self.entry, &scope_id)?;
        let credentials = validate_child_observation(self.entry, &scope_id, &obs)?;
        Ok(ChildEvidence {
            scope: self.scope,
            subject: self.entry.subject,
            identity: self.entry.identity,
            leaf: obs.independent.earliest_leaf,
            credentials,
            workload_policy: obs.independent.workload_policy,
        })
    }
}

pub(super) fn validate_child_observation(
    entry: &RegisteredChild,
    scope: &ScopeIdentity,
    o: &ChildObservation,
) -> Result<Credentials> {
    let i = o.independent;
    let ok = o.live_before
        && o.live_after
        && o.threads_stable
        && !o.threads.is_empty()
        && (o.pid, o.parent_pid, o.start_ticks) == (entry.pid, entry.parent_pid, entry.start_ticks)
        && birth_id(o.pid, o.start_ticks) == entry.identity
        && o.executable == entry.expected_exe
        && o.cgroup_path == entry.expected_cgroup_path
        && i.earliest_leaf == entry.leaf
        && i.boot_operation == entry.subject.operation
        && i.kvm_api == REQUIRED_KVM_API
        && i.kvm_birth == entry.identity
        && i.policy_generation == scope.policy_generation
        && i.workload_policy == scope.workload_policy;
    if !ok {
        return Err(Refusal::Child);
    }
    let exp_ns = [
        scope.pid_namespace,
        scope.user_namespace,
        scope.cgroup_namespace,
        scope.mount_namespace,
    ];
    let mut first = None;
    for t in &o.threads {
        if t.policy != 0 || t.nss != exp_ns || !cpus_within(&t.allowed_cpus, &entry.allowed_cpus)? {
            return Err(Refusal::Child);
        }
        t.credentials
            .check(scope.owner.uid, scope.owner.primary_gid)?;
        first = Some(t.credentials);
    }
    first.ok_or(Refusal::Child)
}

fn ch<E>(_: E) -> Refusal {
    Refusal::Child
}
fn open_dir(dir: &File, name: &str) -> Result<File> {
    fs::openat(dir, name, DIR_FLAGS, Mode::empty())
        .map(File::from)
        .map_err(ch)
}

fn cpus_within(thread_cpus: &Cpus, allowed: &Cpus) -> Result<bool> {
    let parse = |v: &Cpus| -> Result<Vec<(u32, u32)>> {
        v.control_value()
            .split(',')
            .map(|p| {
                let (lo, hi) = p.split_once('-').unwrap_or((p, p));
                Ok((lo.parse().map_err(ch)?, hi.parse().map_err(ch)?))
            })
            .collect()
    };
    let (want, bound) = (parse(thread_cpus)?, parse(allowed)?);
    Ok(want
        .into_iter()
        .all(|(lo, hi)| bound.iter().any(|&(b0, b1)| lo >= b0 && hi <= b1)))
}

pub(super) fn parse_cgroup_v2_path(text: &str) -> Result<String> {
    let mut lines = text.lines();
    let first = lines.next().ok_or(Refusal::Child)?;
    let path = first.strip_prefix("0::").ok_or(Refusal::Child)?;
    (lines.next().is_none() && path.starts_with('/') && !path.contains(".."))
        .then(|| path.to_owned())
        .ok_or(Refusal::Child)
}

fn read_stable_threads(proc_pid_dir: &File) -> Result<(bool, Vec<ThreadSample>)> {
    for _ in 0..STABLE_TASK_RETRIES {
        let before = list_task_ids(proc_pid_dir)?;
        let tasks = open_dir(proc_pid_dir, "task")?;
        let mut samples = Vec::with_capacity(before.len());
        for &tid in &before {
            let td = open_dir(&tasks, &tid.to_string())?;
            let st = read_text(open_proc_file(&td, "stat")?, STAT_LIMIT)?;
            let (_, _, policy) = parse_proc_stat(&st).map_err(ch)?;
            let status = read_text(open_proc_file(&td, "status")?, STATUS_LIMIT).map_err(ch)?;
            let (credentials, allowed_cpus) = parse_thread_status(&status)?;
            let nss = [
                read_ns(&td, "ns/pid").map_err(ch)?,
                read_ns(&td, "ns/user").map_err(ch)?,
                read_ns(&td, "ns/cgroup").map_err(ch)?,
                read_ns(&td, "ns/mnt").map_err(ch)?,
            ];
            samples.push(ThreadSample {
                tid,
                policy,
                credentials,
                allowed_cpus,
                nss,
            });
        }
        if before == list_task_ids(proc_pid_dir)? {
            return Ok((true, samples));
        }
    }
    Ok((false, Vec::new()))
}

fn list_task_ids(proc_pid_dir: &File) -> Result<Vec<u32>> {
    let tasks = open_dir(proc_pid_dir, "task")?;
    let mut ids = Vec::new();
    for entry in Dir::read_from(tasks.as_fd()).map_err(ch)? {
        let entry = entry.map_err(ch)?;
        let name = entry.file_name().to_str().map_err(ch)?;
        if matches!(name, "." | "..") {
            continue;
        }
        if ids.len() == THREAD_LIMIT || !name.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Refusal::Child);
        }
        ids.push(name.parse().map_err(ch)?);
    }
    ids.sort_unstable();
    (!ids.is_empty()).then_some(ids).ok_or(Refusal::Child)
}

pub(super) fn parse_thread_status(text: &str) -> Result<(Credentials, Cpus)> {
    let f = |k: &str| status_field(text, k).map_err(ch);
    let ids = |k: &str| -> Result<[u32; 4]> {
        let v: Vec<u32> = f(k)?
            .split_ascii_whitespace()
            .map(|w| w.parse::<u32>().map_err(ch))
            .collect::<Result<_>>()?;
        v.try_into().map_err(ch)
    };
    let m = |k: &str| u64::from_str_radix(f(k)?, 16).map_err(ch);
    let allowed = Cpus::parse(f("Cpus_allowed_list:")?.as_bytes()).map_err(ch)?;
    let creds = Credentials {
        uids: ids("Uid:")?,
        gids: ids("Gid:")?,
        masks: [
            m("CapInh:")?,
            m("CapPrm:")?,
            m("CapEff:")?,
            m("CapBnd:")?,
            m("CapAmb:")?,
        ],
        no_new_privs: f("NoNewPrivs:")?.parse().map_err(ch)?,
        groups: f("Groups:")?.split_ascii_whitespace().count(),
    };
    Ok((creds, allowed))
}
