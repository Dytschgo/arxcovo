//! Direct-parent child registry, thread/credential inspection and witness.
#![forbid(unsafe_code)]

use std::{fs::File, os::fd::AsFd};

use rustix::fs::{self, Dir, Mode, OFlags};

use super::{
    super::{
        super::{Binding, BootSubject, ChildCustody, Cpus, FileIdentity, Id, Refusal, Result},
        ChildEvidence, ChildWitness, Credentials, InstalledOwnerScope, ScopeIdentity,
    },
    open_proc_file, parse_proc_stat, read_ns, read_text,
    scope::{birth_id, pidfd_live},
    status_field,
};
use crate::vm::linux_cgroup_spawn::native::Child as SpawnedChild;

const THREAD_LIMIT: usize = 256;
const STATUS_LIMIT: u64 = 64 * 1024;
const STAT_LIMIT: u64 = 4096;
const CGROUP_LIMIT: u64 = 4096;
const STABLE_TASK_RETRIES: usize = 3;
const REQUIRED_KVM_API: u32 = 12;

/// Exact attempt identity key used by the direct-parent child registry.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(in crate::vm) struct AttemptKey {
    store: Id,
    operation: Id,
    vm: Id,
    generation: Id,
    boot_nonce: Id,
}

impl AttemptKey {
    pub(in crate::vm) fn from_subject(subject: BootSubject) -> Self {
        Self {
            store: subject.store,
            operation: subject.operation,
            vm: subject.vm,
            generation: subject.generation,
            boot_nonce: subject.boot_nonce,
        }
    }

    pub(super) fn valid(self) -> bool {
        [
            self.store,
            self.operation,
            self.vm,
            self.generation,
            self.boot_nonce,
        ]
        .into_iter()
        .all(|id| id != [0; 16])
    }
}

/// Non-cloneable token returned by validated placement. Implements only
/// `ChildCustody::identity` for comparison and journaling.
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ThreadSample {
    pub(super) tid: u32,
    pub(super) policy: u32,
    pub(super) credentials: Credentials,
    pub(super) allowed_cpus: Cpus,
    pub(super) pid_namespace: Id,
    pub(super) user_namespace: Id,
    pub(super) cgroup_namespace: Id,
    pub(super) mount_namespace: Id,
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
    pub(super) kvm_api: u32,
    pub(super) kvm_birth: Id,
    pub(super) workload_policy: [u8; 32],
    pub(super) policy_generation: u64,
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
    pub(super) expected_exe: FileIdentity,
    pub(super) expected_cgroup_path: String,
    pub(super) kvm_api: u32,
    pub(super) workload_policy: [u8; 32],
    pub(super) policy_generation: u64,
    pub(super) allowed_cpus: Cpus,
    pub(super) handle: Option<SpawnedChild>,
}

/// Expected phase-specific kernel and workload-policy anchors bound at child
/// registration. Confers no issuance right without a genuine spawned `Child`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct SpawnPolicy<'a> {
    pub(in crate::vm) expected_exe: FileIdentity,
    pub(in crate::vm) expected_cgroup_path: &'a str,
    pub(in crate::vm) kvm_api: u32,
    pub(in crate::vm) workload_policy: [u8; 32],
    pub(in crate::vm) policy_generation: u64,
}

impl RegisteredChild {
    pub(super) fn from_spawned(
        binding: &Binding,
        child: SpawnedChild,
        procfs: &File,
        policy: SpawnPolicy<'_>,
    ) -> Result<Self> {
        let key = AttemptKey::from_subject(binding.subject);
        if !key.valid()
            || policy.expected_cgroup_path.is_empty()
            || !policy.expected_cgroup_path.starts_with('/')
        {
            return Err(Refusal::Child);
        }
        if !pidfd_live(child.pidfd())? {
            return Err(Refusal::Child);
        }
        let pid = u32::try_from(child.pid().as_raw_nonzero().get()).map_err(|_| Refusal::Child)?;
        let parent_pid = u32::try_from(rustix::process::getpid().as_raw_nonzero().get())
            .map_err(|_| Refusal::Child)?;
        let dir = open_pid_dir(procfs, pid)?;
        let (observed_parent, start_ticks, _) =
            parse_proc_stat(&read_text(open_proc_file(&dir, "stat")?, STAT_LIMIT)?)
                .map_err(|_| Refusal::Child)?;
        if observed_parent != parent_pid || !pidfd_live(child.pidfd())? {
            return Err(Refusal::Child);
        }
        let leaf = binding
            .hierarchy
            .scopes()
            .last()
            .ok_or(Refusal::Child)?
            .directory;
        let identity = birth_id(pid, start_ticks);
        Ok(Self {
            key,
            subject: binding.subject,
            identity,
            pid,
            parent_pid,
            start_ticks,
            leaf,
            expected_exe: policy.expected_exe,
            expected_cgroup_path: policy.expected_cgroup_path.to_owned(),
            kvm_api: policy.kvm_api,
            workload_policy: policy.workload_policy,
            policy_generation: policy.policy_generation,
            allowed_cpus: binding.peak.cpus.clone(),
            handle: Some(child),
        })
    }
}

pub(super) struct KernelChildSource {
    procfs: File,
}

impl KernelChildSource {
    pub(super) fn new(procfs: File) -> Self {
        Self { procfs }
    }
}

impl ChildSnapshotSource for KernelChildSource {
    fn observe(&self, entry: &RegisteredChild, _scope: &ScopeIdentity) -> Result<ChildObservation> {
        let Some(handle) = entry.handle.as_ref() else {
            return Err(Refusal::Child);
        };
        let live_before = pidfd_live(handle.pidfd()).map_err(|_| Refusal::Child)?;
        if !live_before {
            return Err(Refusal::Child);
        }
        let dir = open_pid_dir(&self.procfs, entry.pid)?;
        let (parent_pid, start_ticks, _) =
            parse_proc_stat(&read_text(open_proc_file(&dir, "stat")?, STAT_LIMIT)?)
                .map_err(|_| Refusal::Child)?;
        let executable = read_exe_identity(&dir)?;
        let cgroup_path = parse_cgroup_v2_path(
            &read_text(open_proc_file(&dir, "cgroup")?, CGROUP_LIMIT)
                .map_err(|_| Refusal::Child)?,
        )?;
        let (threads_stable, threads) = read_stable_threads(&dir)?;
        let live_after = pidfd_live(handle.pidfd()).map_err(|_| Refusal::Child)?;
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
            kvm_api: entry.kvm_api,
            kvm_birth: entry.identity,
            workload_policy: entry.workload_policy,
            policy_generation: entry.policy_generation,
        })
    }

    fn is_live(&self, entry: &RegisteredChild) -> Result<bool> {
        let Some(handle) = entry.handle.as_ref() else {
            return Ok(false);
        };
        pidfd_live(handle.pidfd()).map_err(|_| Refusal::Child)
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
        let observed = self.source.observe(self.entry, &scope_id)?;
        let credentials = validate_child_observation(self.entry, &scope_id, &observed)?;
        Ok(ChildEvidence {
            scope: self.scope,
            subject: self.entry.subject,
            identity: self.entry.identity,
            leaf: self.entry.leaf,
            credentials,
            workload_policy: observed.workload_policy,
        })
    }
}

pub(super) fn validate_child_observation(
    entry: &RegisteredChild,
    scope: &ScopeIdentity,
    observed: &ChildObservation,
) -> Result<Credentials> {
    if !observed.live_before
        || !observed.live_after
        || !observed.threads_stable
        || observed.threads.is_empty()
        || observed.pid != entry.pid
        || observed.parent_pid != entry.parent_pid
        || observed.start_ticks != entry.start_ticks
        || birth_id(observed.pid, observed.start_ticks) != entry.identity
        || observed.executable != entry.expected_exe
        || observed.cgroup_path != entry.expected_cgroup_path
        || observed.kvm_api != REQUIRED_KVM_API
        || observed.kvm_birth != entry.identity
        || observed.policy_generation != scope.policy_generation
        || observed.workload_policy != scope.workload_policy
    {
        return Err(Refusal::Child);
    }
    let mut first = None;
    for thread in &observed.threads {
        if thread.policy != 0
            || thread.pid_namespace != scope.pid_namespace
            || thread.user_namespace != scope.user_namespace
            || thread.cgroup_namespace != scope.cgroup_namespace
            || thread.mount_namespace != scope.mount_namespace
        {
            return Err(Refusal::Child);
        }
        thread
            .credentials
            .check(scope.owner.uid, scope.owner.primary_gid)?;
        if !cpus_within(&thread.allowed_cpus, &entry.allowed_cpus)? {
            return Err(Refusal::Child);
        }
        first = Some(thread.credentials);
    }
    first.ok_or(Refusal::Child)
}

fn cpus_within(thread_cpus: &Cpus, allowed: &Cpus) -> Result<bool> {
    // Compare normalized interval representations via control_value roundtrip
    // or exact containment: every thread CPU must lie inside the leaf's cpuset.
    let parse_ranges = |value: &Cpus| -> Result<Vec<(u32, u32)>> {
        let mut ranges = Vec::new();
        for part in value.control_value().split(',') {
            if part.is_empty() {
                return Err(Refusal::Child);
            }
            let (lo, hi) = part.split_once('-').unwrap_or((part, part));
            let lo: u32 = lo.parse().map_err(|_| Refusal::Child)?;
            let hi: u32 = hi.parse().map_err(|_| Refusal::Child)?;
            ranges.push((lo, hi));
        }
        Ok(ranges)
    };
    let want = parse_ranges(thread_cpus)?;
    let bound = parse_ranges(allowed)?;
    Ok(want
        .into_iter()
        .all(|(lo, hi)| bound.iter().any(|&(b_lo, b_hi)| lo >= b_lo && hi <= b_hi)))
}

fn open_pid_dir(procfs: &File, pid: u32) -> Result<File> {
    fs::openat(
        procfs,
        pid.to_string(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|_| Refusal::Child)
}

fn read_exe_identity(dir: &File) -> Result<FileIdentity> {
    let exe = File::from(
        fs::openat(dir, "exe", OFlags::PATH | OFlags::CLOEXEC, Mode::empty())
            .map_err(|_| Refusal::Child)?,
    );
    let stat = fs::fstat(&exe).map_err(|_| Refusal::Child)?;
    Ok(FileIdentity {
        volume: stat.st_dev,
        file: u128::from(stat.st_ino).to_le_bytes(),
    })
}

pub(super) fn parse_cgroup_v2_path(text: &str) -> Result<String> {
    let mut lines = text.lines();
    let first = lines.next().ok_or(Refusal::Child)?;
    if lines.next().is_some() {
        return Err(Refusal::Child);
    }
    let path = first.strip_prefix("0::").ok_or(Refusal::Child)?;
    if !path.starts_with('/') || path.contains("..") {
        return Err(Refusal::Child);
    }
    Ok(path.to_owned())
}

fn read_stable_threads(proc_pid_dir: &File) -> Result<(bool, Vec<ThreadSample>)> {
    for _ in 0..STABLE_TASK_RETRIES {
        let before = list_task_ids(proc_pid_dir)?;
        let mut samples = Vec::with_capacity(before.len());
        let tasks = open_task_dir(proc_pid_dir)?;
        for &tid in &before {
            let thread_dir = File::from(
                fs::openat(
                    &tasks,
                    tid.to_string(),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| Refusal::Child)?,
            );
            let (_, _, policy) = parse_proc_stat(&read_text(
                open_proc_file(&thread_dir, "stat")?,
                STAT_LIMIT,
            )?)
            .map_err(|_| Refusal::Child)?;
            let status = read_text(open_proc_file(&thread_dir, "status")?, STATUS_LIMIT)
                .map_err(|_| Refusal::Child)?;
            let (credentials, allowed_cpus) = parse_thread_status(&status)?;
            samples.push(ThreadSample {
                tid,
                policy,
                credentials,
                allowed_cpus,
                pid_namespace: read_ns(&thread_dir, "ns/pid").map_err(|_| Refusal::Child)?,
                user_namespace: read_ns(&thread_dir, "ns/user").map_err(|_| Refusal::Child)?,
                cgroup_namespace: read_ns(&thread_dir, "ns/cgroup").map_err(|_| Refusal::Child)?,
                mount_namespace: read_ns(&thread_dir, "ns/mnt").map_err(|_| Refusal::Child)?,
            });
        }
        let after = list_task_ids(proc_pid_dir)?;
        if before == after {
            return Ok((true, samples));
        }
    }
    Ok((false, Vec::new()))
}

fn open_task_dir(proc_pid_dir: &File) -> Result<File> {
    fs::openat(
        proc_pid_dir,
        "task",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|_| Refusal::Child)
}

fn list_task_ids(proc_pid_dir: &File) -> Result<Vec<u32>> {
    let tasks = open_task_dir(proc_pid_dir)?;
    let mut ids = Vec::new();
    for entry in Dir::read_from(tasks.as_fd()).map_err(|_| Refusal::Child)? {
        let entry = entry.map_err(|_| Refusal::Child)?;
        let name = entry.file_name().to_str().map_err(|_| Refusal::Child)?;
        if matches!(name, "." | "..") {
            continue;
        }
        if ids.len() == THREAD_LIMIT || !name.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Refusal::Child);
        }
        let tid: u32 = name.parse().map_err(|_| Refusal::Child)?;
        ids.push(tid);
    }
    ids.sort_unstable();
    if ids.is_empty() {
        return Err(Refusal::Child);
    }
    Ok(ids)
}

pub(super) fn parse_thread_status(text: &str) -> Result<(Credentials, Cpus)> {
    let ids = |key: &str| -> Result<[u32; 4]> {
        let values: Vec<u32> = status_field(text, key)
            .map_err(|_| Refusal::Child)?
            .split_ascii_whitespace()
            .map(|word| word.parse::<u32>().map_err(|_| Refusal::Child))
            .collect::<Result<_>>()?;
        values.try_into().map_err(|_| Refusal::Child)
    };
    let mask = |key: &str| -> Result<u64> {
        u64::from_str_radix(status_field(text, key).map_err(|_| Refusal::Child)?, 16)
            .map_err(|_| Refusal::Child)
    };
    let no_new_privs: u8 = status_field(text, "NoNewPrivs:")
        .map_err(|_| Refusal::Child)?
        .parse()
        .map_err(|_| Refusal::Child)?;
    let groups = status_field(text, "Groups:")
        .map_err(|_| Refusal::Child)?
        .split_ascii_whitespace()
        .count();
    let allowed_text = status_field(text, "Cpus_allowed_list:").map_err(|_| Refusal::Child)?;
    let allowed_cpus = Cpus::parse(allowed_text.as_bytes()).map_err(|_| Refusal::Child)?;
    Ok((
        Credentials {
            uids: ids("Uid:")?,
            gids: ids("Gid:")?,
            masks: [
                mask("CapInh:")?,
                mask("CapPrm:")?,
                mask("CapEff:")?,
                mask("CapBnd:")?,
                mask("CapAmb:")?,
            ],
            no_new_privs,
            groups,
        },
        allowed_cpus,
    ))
}
