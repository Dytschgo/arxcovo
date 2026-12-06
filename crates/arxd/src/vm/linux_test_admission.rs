//! Live TEST admission over held, supervisor-owned evidence. Platform selection
//! stays with the installed issuer.
#![allow(
    dead_code,
    reason = "the installed TEST supervisor will wire this seam"
)]

use super::{
    Action, ClockReading, Id, VmPolicy,
    model::MAX_UTC_MS,
    paths::{ArtifactPin, FileIdentity},
    qemu_args::{GUEST_PORT, GUEST_PORT_ID, MACHINE, NETWORK},
    qualification_record::{GIB, Hash},
    runtime::{FRESHNESS, NativeRefusal, fresh_observation},
};
use std::{
    io::Read,
    time::{Duration, Instant},
};

const CONTROL_LIMIT: usize = 4096;
const MAX_DEPTH: usize = 64;
const MAX_RANGES: usize = CONTROL_LIMIT.div_ceil(2);
const MAX_QUOTA: u64 = (1 << 44) - 1; // Linux scheduler MAX_BW, in microseconds.
const PERIOD: u64 = 100_000;
const IDLE_MIN: Duration = Duration::from_secs(600);
const FRESHNESS_MS: i64 = 5_000;
const CONTROLLERS: [&str; 4] = ["cpu", "cpuset", "memory", "pids"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    Hierarchy,
    Control,
    Cpu,
    Ram,
    Tasks,
    Ledger,
    IdleUnverified,
    OwnerActive,
    Freshness,
    Deadline,
    Cancelled,
    Binding,
    Child,
    Assets,
    Storage,
    Network,
    Paused,
    GateClosed,
    CleanupUnconfirmed,
    Spent,
}

type Result<T> = std::result::Result<T, Refusal>;

fn line(buf: &[u8]) -> Result<&str> {
    if buf.len() > CONTROL_LIMIT {
        return Err(Refusal::Control);
    }
    let buf = buf.strip_suffix(b"\n").unwrap_or(buf);
    if !buf.iter().all(|b| matches!(b, b'\t' | b' '..=b'~')) {
        return Err(Refusal::Control);
    }
    std::str::from_utf8(buf).map_err(|_| Refusal::Control)
}

fn decimal(text: &str) -> Result<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Refusal::Control);
    }
    text.parse().map_err(|_| Refusal::Control)
}

fn max_or_number(text: &str) -> Result<Option<u64>> {
    if text == "max" {
        Ok(None)
    } else {
        decimal(text).map(Some)
    }
}

fn controllers(text: &str) -> Result<bool> {
    let mut names = std::collections::BTreeSet::new();
    for name in text.split_ascii_whitespace() {
        if !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || !name.as_bytes()[0].is_ascii_lowercase()
            || !names.insert(name)
        {
            return Err(Refusal::Control);
        }
    }
    Ok(CONTROLLERS.iter().all(|c| names.contains(c)))
}

/// Sorted, normalized intervals. CPU IDs from kernel inputs are never expanded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Cpus(Vec<(u32, u32)>);

impl Cpus {
    pub(crate) fn parse(input: &[u8]) -> Result<Self> {
        let mut cpus = Self(Vec::new());
        for word in line(input)?.split(',') {
            let (start, end) = word.split_once('-').unwrap_or((word, word));
            let id = |value| u32::try_from(decimal(value)?).map_err(|_| Refusal::Control);
            cpus.push(id(start)?, id(end)?)?;
        }
        cpus.count()?;
        Ok(cpus)
    }

    fn push(&mut self, start: u32, end: u32) -> Result<()> {
        if end < start {
            return Err(Refusal::Control);
        }
        if let Some(last) = self.0.last_mut() {
            if start <= last.1 {
                return Err(Refusal::Control);
            }
            if last.1.checked_add(1) == Some(start) {
                last.1 = end;
                return Ok(());
            }
        }
        if self.0.len() == MAX_RANGES {
            return Err(Refusal::Control);
        }
        self.0.push((start, end));
        Ok(())
    }

    fn count(&self) -> Result<u32> {
        let count: u64 = self.0.iter().map(|&(lo, hi)| u64::from(hi - lo) + 1).sum();
        u32::try_from(count).map_err(|_| Refusal::Control)
    }

    fn intersect(&self, other: &Self) -> Result<Self> {
        let mut result = Self(Vec::new());
        let (mut left, mut right) = (0, 0);
        while let (Some(&(left_start, left_end)), Some(&(right_start, right_end))) =
            (self.0.get(left), other.0.get(right))
        {
            let lo = left_start.max(right_start);
            let hi = left_end.min(right_end);
            if lo <= hi {
                result.push(lo, hi)?;
            }
            if left_end <= right_end {
                left += 1;
            }
            if right_end <= left_end {
                right += 1;
            }
        }
        Ok(result)
    }

    fn within(&self, set: &Self) -> Result<bool> {
        Ok(self.intersect(set)? == *self)
    }

    fn control_value(&self) -> String {
        use std::fmt::Write as _;
        let mut text = String::new();
        for &(lo, hi) in &self.0 {
            if !text.is_empty() {
                text.push(',');
            }
            if lo == hi {
                let _ = write!(text, "{lo}");
            } else {
                let _ = write!(text, "{lo}-{hi}");
            }
        }
        text
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Rate {
    pub(crate) quota: u64,
    pub(crate) period: u64,
}

impl Rate {
    fn whole(count: u32) -> Self {
        Self {
            quota: u64::from(count),
            period: 1,
        }
    }

    fn parse(text: &str) -> Result<(Option<u64>, u64)> {
        let mut words = text.split_ascii_whitespace();
        let quota = max_or_number(words.next().ok_or(Refusal::Control)?)?;
        let period = decimal(words.next().ok_or(Refusal::Control)?)?;
        if !(1_000..=1_000_000).contains(&period)
            || quota.is_some_and(|q| !(1_000..=MAX_QUOTA).contains(&q))
            || words.next().is_some()
        {
            return Err(Refusal::Control);
        }
        Ok((quota, period))
    }

    fn min(self, next: Self) -> Result<Self> {
        let lhs = product(self.quota, next.period)?;
        let rhs = product(next.quota, self.period)?;
        Ok(if lhs <= rhs { self } else { next })
    }

    /// Floor once, after exact rational subtraction and division for shared scopes.
    fn remaining(self, shared: Sharing, used: Self) -> Result<u128> {
        if used.period == 0 {
            return Err(Refusal::Ledger);
        }
        let period = match shared {
            Sharing::Owner => self.period.checked_mul(2).ok_or(Refusal::Cpu)?,
            Sharing::VmOnly => self.period,
        };
        let available = product(self.quota, used.period)?;
        let used_quota = product(used.quota, period)?;
        Ok(available.saturating_sub(used_quota) / product(period, used.period)?)
    }
}

fn product(a: u64, b: u64) -> Result<u128> {
    u128::from(a).checked_mul(u128::from(b)).ok_or(Refusal::Cpu)
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Control {
    Controllers,
    Subtree,
    Kind,
    Partition,
    CpuMax,
    CpuBurst,
    EffectiveCpus,
    Cpus,
    MemoryMax,
    MemoryCurrent,
    SwapMax,
    PidsMax,
    PidsCurrent,
}

impl Control {
    pub(crate) fn filename(self) -> &'static str {
        match self {
            Self::Controllers => "cgroup.controllers",
            Self::Subtree => "cgroup.subtree_control",
            Self::Kind => "cgroup.type",
            Self::Partition => "cpuset.cpus.partition",
            Self::CpuMax => "cpu.max",
            Self::CpuBurst => "cpu.max.burst",
            Self::EffectiveCpus => "cpuset.cpus.effective",
            Self::Cpus => "cpuset.cpus",
            Self::MemoryMax => "memory.max",
            Self::MemoryCurrent => "memory.current",
            Self::SwapMax => "memory.swap.max",
            Self::PidsMax => "pids.max",
            Self::PidsCurrent => "pids.current",
        }
    }
}

/// The supervisor holds the entire no-follow cgroup2 path and opens controls
/// relative to the held directories. It reads no more than requested and
/// writes only relative to the original unique attempt leaf.
pub(crate) trait HeldControls {
    fn read(&self, directory: FileIdentity, control: Control) -> Result<impl Read>;
    fn write_leaf(&mut self, leaf: FileIdentity, control: Control, value: &str) -> Result<()>;
}

fn read_control(
    controls: &impl HeldControls,
    directory: FileIdentity,
    control: Control,
) -> Result<String> {
    let mut bytes = Vec::new();
    controls
        .read(directory, control)?
        .take(4097)
        .read_to_end(&mut bytes)
        .map_err(|_| Refusal::Control)?;
    line(&bytes).map(str::to_owned)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Sharing {
    Owner,
    VmOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ScopeRole {
    HostRoot,
    Slice,
    InstalledUnit,
    Delegation,
    Leaf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Scope {
    pub(crate) directory: FileIdentity,
    pub(crate) parent: Option<FileIdentity>,
    pub(crate) role: ScopeRole,
    pub(crate) sharing: Sharing,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Hierarchy {
    pub(crate) boot: Id,
    pub(crate) namespace: Id,
    pub(crate) mount: Id,
    scopes: Vec<Scope>,
}

impl Hierarchy {
    /// Input comes from the no-follow walk in the verified host namespace.
    pub(crate) fn from_held_path(
        boot: Id,
        namespace: Id,
        mount: Id,
        scopes: impl IntoIterator<Item = Scope>,
    ) -> Result<Self> {
        let path = Self {
            boot,
            namespace,
            mount,
            scopes: scopes.into_iter().take(MAX_DEPTH + 1).collect(),
        };
        path.check()?;
        Ok(path)
    }

    pub(crate) fn scopes(&self) -> &[Scope] {
        &self.scopes
    }

    fn check(&self) -> Result<()> {
        let scopes = self.scopes.as_slice();
        let [root, inner @ .., leaf] = scopes else {
            return Err(Refusal::Hierarchy);
        };
        if scopes.len() > MAX_DEPTH
            || root.role != ScopeRole::HostRoot
            || root.parent.is_some()
            || root.sharing != Sharing::Owner
            || leaf.role != ScopeRole::Leaf
            || leaf.sharing != Sharing::VmOnly
        {
            return Err(Refusal::Hierarchy);
        }
        let unit = inner
            .iter()
            .position(|scope| scope.role == ScopeRole::InstalledUnit)
            .ok_or(Refusal::Hierarchy)?;
        if inner[..unit]
            .iter()
            .any(|scope| scope.role != ScopeRole::Slice)
            || inner[unit + 1..]
                .iter()
                .any(|scope| scope.role != ScopeRole::Delegation)
        {
            return Err(Refusal::Hierarchy);
        }
        for (index, scope) in scopes.iter().enumerate().skip(1) {
            let parent = &scopes[index - 1];
            if scope.parent != Some(parent.directory)
                || scopes[..index]
                    .iter()
                    .any(|ancestor| ancestor.directory == scope.directory)
                || scope.directory.volume != root.directory.volume
                || (parent.sharing == Sharing::VmOnly && scope.sharing == Sharing::Owner)
            {
                return Err(Refusal::Hierarchy);
            }
        }
        Ok(())
    }

    fn leaf(&self) -> Result<FileIdentity> {
        self.scopes
            .last()
            .map(|scope| scope.directory)
            .ok_or(Refusal::Hierarchy)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Counts {
    pub(crate) bytes: u64,
    pub(crate) tasks: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ScopeAccounting {
    pub(crate) directory: FileIdentity,
    /// Other committed growth in this scope, without this attempt.
    pub(crate) outstanding: Counts,
    pub(crate) bandwidth: Rate,
    /// Attributed once to this attempt and proved included in the exact sampled counters.
    pub(crate) materialized: Option<(Counts, Counts)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Peak {
    pub(crate) vcpus: u32,
    pub(crate) cpus: Cpus,
    pub(crate) guest_bytes: u64,
    pub(crate) leaf_overhead: Option<u64>,
    pub(crate) external_overhead: Option<u64>,
    pub(crate) tasks: u64,
    pub(crate) disk_bytes: u64,
    pub(crate) inodes: u64,
}

impl Peak {
    fn memory(&self, policy: VmPolicy, recipe_ram: u64, page: u64) -> Result<(u64, u64)> {
        if self.guest_bytes == 0
            || self.guest_bytes > policy.max_guest_ram.min(recipe_ram)
            || !page.is_power_of_two()
            || self.tasks == 0
        {
            return Err(Refusal::Ram);
        }
        let bytes = self
            .guest_bytes
            .checked_add(self.leaf_overhead.ok_or(Refusal::Ram)?)
            .ok_or(Refusal::Ram)?;
        let leaf = bytes.checked_add(page - 1).ok_or(Refusal::Ram)? & !(page - 1);
        let total = leaf
            .checked_add(self.external_overhead.ok_or(Refusal::Ram)?)
            .ok_or(Refusal::Ram)?;
        Ok((leaf, total))
    }

    fn rate(&self) -> Result<Rate> {
        let quota = u64::from(self.vcpus)
            .checked_mul(PERIOD)
            .ok_or(Refusal::Cpu)?;
        if !(1_000..=MAX_QUOTA).contains(&quota) {
            return Err(Refusal::Cpu);
        }
        Ok(Rate {
            quota,
            period: PERIOD,
        })
    }
}

#[derive(Clone)]
pub(crate) struct HostSample {
    pub(crate) possible_cpus: Cpus,
    pub(crate) online: Cpus,
    /// Actual owner affinity, including all owner-side effective masks.
    pub(crate) owner_eligible: Cpus,
    pub(crate) child_affinity: Option<Cpus>,
    pub(crate) mem_available_kib: u64,
    pub(crate) page_size: u64,
    pub(crate) outstanding_host_bytes: u64,
    /// This attempt's non-reclaimable bytes already excluded from this
    /// MemAvailable estimate. Zero if attribution is unavailable.
    pub(crate) materialized_host_bytes: u64,
    pub(crate) accounting: Vec<ScopeAccounting>,
}

#[derive(Clone, Copy)]
struct Counter {
    maximum: Option<u64>,
    current: u64,
}

impl Counter {
    fn check(
        self,
        needed: u64,
        other: u64,
        overlap: u64,
        reserve: u64,
        reason: Refusal,
    ) -> Result<()> {
        if overlap > self.current {
            return Err(Refusal::Ledger);
        }
        let required = growth(needed, other, overlap, reserve, reason)?;
        if let Some(maximum) = self.maximum {
            let headroom = maximum.saturating_sub(self.current);
            if required > headroom {
                return Err(reason);
            }
        }
        Ok(())
    }
}

fn growth(needed: u64, other: u64, overlap: u64, reserve: u64, reason: Refusal) -> Result<u64> {
    needed
        .checked_sub(overlap)
        .ok_or(Refusal::Ledger)?
        .checked_add(other)
        .and_then(|incremental| incremental.checked_add(reserve))
        .ok_or(reason)
}

struct Limits {
    cpus: Cpus,
    quota: Rate,
    memory: u64,
    tasks: u64,
}

impl Limits {
    fn install(&self, controls: &mut impl HeldControls, leaf: FileIdentity) -> Result<()> {
        let cpus = self.cpus.control_value();
        line(cpus.as_bytes())?;
        for (control, value) in [
            (
                Control::CpuMax,
                format!("{} {}", self.quota.quota, self.quota.period),
            ),
            (Control::CpuBurst, "0".to_owned()),
            (Control::Cpus, cpus),
            (Control::MemoryMax, self.memory.to_string()),
            (Control::SwapMax, "0".to_owned()),
            (Control::PidsMax, self.tasks.to_string()),
        ] {
            controls.write_leaf(leaf, control, &value)?;
        }
        self.verify(controls, leaf)
    }

    fn verify(&self, controls: &impl HeldControls, leaf: FileIdentity) -> Result<()> {
        let read = |control| read_control(controls, leaf, control);
        let cpu = Rate::parse(&read(Control::CpuMax)?)?;
        if cpu != (Some(self.quota.quota), self.quota.period)
            || decimal(&read(Control::CpuBurst)?)? != 0
            || decimal(&read(Control::MemoryMax)?)? != self.memory
            || decimal(&read(Control::SwapMax)?)? != 0
            || decimal(&read(Control::PidsMax)?)? != self.tasks
            || Cpus::parse(read(Control::EffectiveCpus)?.as_bytes())? != self.cpus
            || Cpus::parse(read(Control::Cpus)?.as_bytes())? != self.cpus
        {
            return Err(Refusal::Control);
        }
        Ok(())
    }
}

struct ResourceCheck<'a> {
    host: &'a HostSample,
    peak: &'a Peak,
    reserve: u64,
    total: u64,
    limits: Limits,
}

impl<'a> ResourceCheck<'a> {
    fn new(
        host: &'a HostSample,
        peak: &'a Peak,
        policy: VmPolicy,
        recipe_ram: u64,
    ) -> Result<Self> {
        let reserve = policy.ram_reserve.max(16 * GIB);
        let (memory, total) = peak.memory(policy, recipe_ram, host.page_size)?;
        let available = host
            .mem_available_kib
            .checked_mul(1024)
            .ok_or(Refusal::Ram)?;
        if available
            < growth(
                total,
                host.outstanding_host_bytes,
                host.materialized_host_bytes,
                reserve,
                Refusal::Ram,
            )?
        {
            return Err(Refusal::Ram);
        }
        let online = host.online.count()?;
        let eligible_owner = host.owner_eligible.intersect(&host.online)?;
        let busy_owner = eligible_owner.intersect(&peak.cpus)?.count()?;
        if !host.online.within(&host.possible_cpus)?
            || !host.owner_eligible.within(&host.possible_cpus)?
            || !peak.cpus.within(&host.online)?
            || peak.vcpus > policy.max_vcpus
            || peak.cpus.count()? > online / 2
            || eligible_owner.count()? - busy_owner < online - online / 2
        {
            return Err(Refusal::Cpu);
        }
        let limits = Limits {
            cpus: peak.cpus.clone(),
            quota: peak.rate()?,
            memory,
            tasks: peak.tasks,
        };
        Ok(Self {
            host,
            peak,
            reserve,
            total,
            limits,
        })
    }

    fn check(&self, controls: &impl HeldControls, hierarchy: &Hierarchy) -> Result<()> {
        hierarchy.check()?;
        let mut eligible = self.host.online.clone();
        let mut quota = Rate::whole(eligible.count()?);
        let mut enabled = true;
        if hierarchy.scopes.len() != self.host.accounting.len() {
            return Err(Refusal::Ledger);
        }
        for (scope, accounting) in hierarchy.scopes.iter().zip(&self.host.accounting) {
            let read = |control| read_control(controls, scope.directory, control);
            if scope.directory != accounting.directory {
                return Err(Refusal::Ledger);
            }
            if !enabled || !controllers(&read(Control::Controllers)?)? {
                return Err(Refusal::Hierarchy);
            }
            enabled = controllers(&read(Control::Subtree)?)?;
            let effective = Cpus::parse(read(Control::EffectiveCpus)?.as_bytes())?;
            if !effective.within(&self.host.possible_cpus)? {
                return Err(Refusal::Cpu);
            }
            eligible = eligible.intersect(&effective)?;
            if scope.role != ScopeRole::HostRoot {
                quota = quota.min(self.check_non_root(scope, accounting, &read)?)?;
            }
            let capacity = quota.min(Rate::whole(eligible.count()?))?;
            if capacity.remaining(scope.sharing, accounting.bandwidth)?
                < u128::from(self.peak.vcpus)
            {
                return Err(Refusal::Cpu);
            }
        }
        if let Some(affinity) = &self.host.child_affinity {
            if !affinity.within(&self.host.possible_cpus)? {
                return Err(Refusal::Cpu);
            }
            eligible = eligible.intersect(affinity)?;
        }
        if !self.peak.cpus.within(&eligible)? {
            return Err(Refusal::Cpu);
        }
        Ok(())
    }

    fn check_non_root(
        &self,
        scope: &Scope,
        accounting: &ScopeAccounting,
        read: &impl Fn(Control) -> Result<String>,
    ) -> Result<Rate> {
        if read(Control::Kind)? != "domain" || read(Control::Partition)? != "member" {
            return Err(Refusal::Hierarchy);
        }
        let (quota, period) = Rate::parse(&read(Control::CpuMax)?)?;
        let memory = Counter {
            maximum: max_or_number(&read(Control::MemoryMax)?)?,
            current: decimal(&read(Control::MemoryCurrent)?)?,
        };
        if memory.maximum.is_some_and(|max| memory.current > max) {
            return Err(Refusal::Ram);
        }
        let pids = Counter {
            maximum: max_or_number(&read(Control::PidsMax)?)?,
            current: decimal(&read(Control::PidsCurrent)?)?,
        };
        let overlap =
            accounting
                .materialized
                .map_or(Ok(Counts::default()), |(included, sampled)| {
                    if (Counts {
                        bytes: memory.current,
                        tasks: pids.current,
                    }) != sampled
                    {
                        return Err(Refusal::Ledger);
                    }
                    Ok(included)
                })?;
        let peak = if scope.role == ScopeRole::Leaf {
            self.limits.memory
        } else {
            self.total
        };
        let reserve = if scope.sharing == Sharing::Owner {
            self.reserve
        } else {
            0
        };
        memory.check(
            peak,
            accounting.outstanding.bytes,
            overlap.bytes,
            reserve,
            Refusal::Ram,
        )?;
        pids.check(
            self.limits.tasks,
            accounting.outstanding.tasks,
            overlap.tasks,
            0,
            Refusal::Tasks,
        )?;
        Ok(quota.map_or(Rate::whole(u32::MAX), |quota| Rate { quota, period }))
    }
}

/// The shared TEST lifecycle carries only operation and boot identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BootSubject {
    pub(crate) store: Id,
    pub(crate) operation: Id,
    pub(crate) action: Action,
    pub(crate) phase: Id,
    pub(crate) vm: Id,
    pub(crate) generation: Id,
    pub(crate) boot_nonce: Id,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Disposition {
    Pending,
    Released,
    Dirty,
    Quarantined,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdmissionError {
    Refused(Refusal),
    Replay(Disposition),
}

impl From<Refusal> for AdmissionError {
    fn from(value: Refusal) -> Self {
        Self::Refused(value)
    }
}

pub(crate) trait ContainmentBackend {
    type Authority;
    type Session;

    fn start(&mut self, authority: Self::Authority) -> Result<Self::Session>;
    fn resume(session: &mut Self::Session) -> Result<()>;
    /// Refresh live admission and return readiness only for this boot.
    fn ready(session: &mut Self::Session) -> Result<bool>;
    fn stop(session: &mut Self::Session) -> Result<()>;
    fn release(session: &mut Self::Session) -> Result<Disposition>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Owner {
    pub(crate) uid: u32,
    pub(crate) primary_gid: u32,
    pub(crate) peer: Id,
    pub(crate) session: Id,
}

impl Owner {
    #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
    fn eligible(self) -> bool {
        super::linux_kvm_paused::Owner {
            uid: self.uid,
            gid: self.primary_gid,
        }
        .valid()
    }

    #[cfg(not(any(test, all(target_os = "linux", target_arch = "x86_64"))))]
    fn eligible(self) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RecipePin {
    pub(crate) digest: Hash,
    pub(crate) max_ram: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ImmutableAsset {
    pub(crate) held: FileIdentity,
    pub(crate) anchor: FileIdentity,
    pub(crate) pin: ArtifactPin,
    pub(crate) verity: Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum VerityRole {
    Executable,
    UefiCode,
}

#[derive(Clone, Copy)]
pub(crate) struct HeldImmutable {
    pub(crate) identity: FileIdentity,
    pub(crate) anchor: FileIdentity,
    pub(crate) readonly_regular: bool,
    pub(crate) measured_verity: Hash,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Assets {
    pub(crate) qemu: ImmutableAsset,
    pub(crate) code: ImmutableAsset,
    pub(crate) vars: FileIdentity,
    pub(crate) disk: FileIdentity,
    pub(crate) seed: ImmutableAsset,
    pub(crate) golden: Option<ImmutableAsset>,
    /// Protected, ordered identity and digest manifest for loader, libraries,
    /// modules and firmware. The adapter keeps the individual objects held.
    pub(crate) runtime_closure: Hash,
}

impl Assets {
    fn check(&self) -> Result<()> {
        let mut roles = vec![self.vars, self.disk];
        if self.vars == self.disk {
            return Err(Refusal::Assets);
        }
        for object in [
            Some(self.qemu),
            Some(self.code),
            Some(self.seed),
            self.golden,
        ]
        .into_iter()
        .flatten()
        {
            if object.held != object.anchor
                || roles.contains(&object.held)
                || object.pin.size == 0
                || object.verity == [0; 32]
            {
                return Err(Refusal::Assets);
            }
            roles.push(object.held);
        }
        Ok(())
    }

    fn verify_boot_bytes(&self, fence: &impl LinuxFence) -> Result<()> {
        for (role, expected, byte_limit) in [
            (VerityRole::Executable, self.qemu, 512 << 20),
            (VerityRole::UefiCode, self.code, 16 << 20),
        ] {
            let (held, reader) = fence.held_immutable(role)?;
            if !held.readonly_regular
                || held.identity != expected.held
                || held.anchor != expected.anchor
                || held.measured_verity != expected.verity
                || !expected
                    .pin
                    .verify(reader, byte_limit)
                    .map_err(|_| Refusal::Assets)?
            {
                return Err(Refusal::Assets);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Claim {
    pub(crate) id: Id,
    pub(crate) writer_epoch: Id,
    pub(crate) workspace_mount: Id,
    pub(crate) outer_mount: Id,
}

#[derive(Clone, Copy)]
pub(crate) struct StorageGrowth {
    pub(crate) bytes: u64,
    pub(crate) inodes: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct StorageSample {
    pub(crate) workspace: StorageGrowth,
    pub(crate) outer: StorageGrowth,
    /// Growth remaining against the charged claim, after proven materialization.
    pub(crate) pending: StorageGrowth,
}

impl StorageSample {
    fn check(self, peak: &Peak) -> Result<()> {
        if peak.disk_bytes == 0
            || peak.inodes == 0
            || self.pending.bytes > peak.disk_bytes
            || self.pending.inodes > peak.inodes
            || [self.workspace, self.outer]
                .iter()
                .any(|free| free.bytes < self.pending.bytes || free.inodes < self.pending.inodes)
        {
            return Err(Refusal::Storage);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Idle {
    pub(crate) owner: Owner,
    pub(crate) boot: Id,
    pub(crate) source: Id,
    pub(crate) continuous_from: Instant,
    pub(crate) source_capture: Stamp,
}

impl Idle {
    fn follows(self, earlier: Self) -> bool {
        self.continuous_from == earlier.continuous_from
            && self.source_capture.monotonic >= earlier.source_capture.monotonic
            && match (earlier.source_capture.utc_ms, self.source_capture.utc_ms) {
                (Some(earlier), Some(later)) => later >= earlier,
                (Some(_), None) => false,
                _ => true,
            }
    }

    fn check(self, binding: &Binding, now: ClockReading) -> Result<()> {
        if self.owner != binding.owner
            || self.boot != binding.hierarchy.boot
            || self.source != binding.activity_source
            || self.continuous_from > self.source_capture.monotonic
        {
            return Err(Refusal::IdleUnverified);
        }
        Captures::one(self.source_capture)
            .check(now)
            .map_err(|_| Refusal::IdleUnverified)?;
        if self
            .source_capture
            .monotonic
            .duration_since(self.continuous_from)
            < IDLE_MIN
        {
            return Err(Refusal::OwnerActive);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Stamp {
    pub(crate) monotonic: Instant,
    pub(crate) utc_ms: Option<i64>,
}

#[derive(Clone, Copy)]
struct Captures {
    earliest: Instant,
    latest: Instant,
    utc_min: Option<i64>,
    utc_max: Option<i64>,
}

impl Captures {
    fn one(stamp: Stamp) -> Self {
        Self {
            earliest: stamp.monotonic,
            latest: stamp.monotonic,
            utc_min: stamp.utc_ms,
            utc_max: stamp.utc_ms,
        }
    }

    fn include(&mut self, stamp: Stamp) {
        self.earliest = self.earliest.min(stamp.monotonic);
        self.latest = self.latest.max(stamp.monotonic);
        if let Some(utc) = stamp.utc_ms {
            self.utc_min = Some(self.utc_min.map_or(utc, |min| min.min(utc)));
            self.utc_max = Some(self.utc_max.map_or(utc, |max| max.max(utc)));
        }
    }

    fn check(self, now: ClockReading) -> Result<()> {
        fresh_observation(
            self.earliest,
            now.monotonic,
            NativeRefusal::ReservesUnverified,
        )
        .map_err(|_| Refusal::Freshness)?;
        if self.latest > now.monotonic
            || self
                .utc_min
                .is_some_and(|utc| !valid_utc(utc) || now.utc_ms.saturating_sub(utc) > FRESHNESS_MS)
            || self.utc_max.is_some_and(|utc| utc > now.utc_ms)
        {
            return Err(Refusal::Freshness);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TimePair {
    pub(crate) monotonic: Instant,
    pub(crate) utc_ms: i64,
}

impl TimePair {
    fn min(self, other: Self) -> Self {
        Self {
            monotonic: self.monotonic.min(other.monotonic),
            utc_ms: self.utc_ms.min(other.utc_ms),
        }
    }
}

fn valid_utc(utc: i64) -> bool {
    (0..=MAX_UTC_MS).contains(&utc)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Validity {
    pub(crate) issued: TimePair,
    pub(crate) operation: TimePair,
    pub(crate) claim: TimePair,
    pub(crate) phase: TimePair,
    pub(crate) lease: TimePair,
}

impl Validity {
    fn deadline(self, check: Check) -> TimePair {
        if check == Check::Running {
            self.lease.min(self.claim)
        } else {
            self.lease
                .min(self.operation)
                .min(self.claim)
                .min(self.phase)
        }
    }

    fn check(self, now: ClockReading, previous: ClockReading, check: Check) -> Result<()> {
        if [
            self.issued,
            self.operation,
            self.claim,
            self.phase,
            self.lease,
        ]
        .iter()
        .any(|time| !valid_utc(time.utc_ms))
            || now.utc_ms < self.issued.utc_ms
            || now.monotonic < self.issued.monotonic
            || now.utc_ms < previous.utc_ms
            || now.monotonic < previous.monotonic
        {
            return Err(Refusal::Deadline);
        }
        before(now, self.deadline(check))
    }
}

fn before(now: ClockReading, deadline: TimePair) -> Result<()> {
    if !valid_utc(now.utc_ms)
        || now.monotonic >= deadline.monotonic
        || now.utc_ms >= deadline.utc_ms
    {
        return Err(Refusal::Deadline);
    }
    Ok(())
}

/// Protected runtime and network stack enrollment, including the selected
/// restricted-user network class. Diskless qualification has its own type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct NetworkSubject {
    pub(crate) host_boot: Id,
    pub(crate) stack: Hash,
    pub(crate) recipe: Hash,
}

#[derive(Clone, Copy)]
pub(crate) struct Listener {
    pub(crate) positive_control: bool,
    pub(crate) tcp_accepts: u32,
    pub(crate) udp_receipts: u32,
    pub(crate) settled: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct NetworkReceipt {
    pub(crate) subject: NetworkSubject,
    pub(crate) issued: TimePair,
    pub(crate) expires: TimePair,
    pub(crate) challenge: Id,
    pub(crate) completed_challenge: Id,
    /// Host management, loopback alias, LAN, resolver, in that order.
    pub(crate) witnesses: [Listener; 4],
    pub(crate) guest: GuestNetwork,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum GuestNetwork {
    /// NIC operational, expected DHCP lease and on-link route, matching
    /// nonce-bound attempts completed, and IPv6 proved unavailable.
    RestrictedDhcp,
    Incomplete,
}

impl NetworkReceipt {
    fn check(self, binding: &Binding, now: ClockReading) -> Result<()> {
        if self.subject != binding.network
            || !valid_utc(self.issued.utc_ms)
            || !valid_utc(self.expires.utc_ms)
            || self.issued.monotonic > now.monotonic
            || self.issued.utc_ms > now.utc_ms
            || before(now, self.expires).is_err()
            || self.challenge != self.completed_challenge
            || self.guest != GuestNetwork::RestrictedDhcp
            || self.witnesses.iter().any(|w| {
                !w.positive_control || w.tcp_accepts != 0 || w.udp_receipts != 0 || !w.settled
            })
        {
            return Err(Refusal::Network);
        }
        Ok(())
    }
}

/// Dynamic values of the closed Linux boot plan. Media filenames are supplied
/// by the held-object adapter and must resolve to the original role handles.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Plan {
    pub(crate) code: String,
    pub(crate) vars: String,
    pub(crate) disk: String,
    pub(crate) seed: String,
    pub(crate) golden: Option<String>,
    pub(crate) qmp: String,
    pub(crate) guest: String,
    pub(crate) descriptors: Vec<Descriptor>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Descriptor {
    pub(crate) number: u32,
    pub(crate) object: FileIdentity,
}

impl Plan {
    fn check_slots(&self, peak: &Peak, assets: &Assets) -> Result<()> {
        const MIB: u64 = 1 << 20;
        let paths = [
            Some(&self.code),
            Some(&self.vars),
            Some(&self.disk),
            Some(&self.seed),
            self.golden.as_ref(),
            Some(&self.qmp),
            Some(&self.guest),
        ];
        for (index, path) in paths.iter().copied().enumerate() {
            if let Some(path) = path
                && (!absolute_slot(path) || paths[..index].contains(&Some(path)))
            {
                return Err(Refusal::Network);
            }
        }
        if self.qmp.len().max(self.guest.len()) > 107
            || self.descriptors.len() > 32
            || self.golden.is_some() != assets.golden.is_some()
            || !peak.guest_bytes.is_multiple_of(MIB)
        {
            return Err(Refusal::Binding);
        }
        let media = [
            Some(assets.code.held),
            Some(assets.vars),
            Some(assets.disk),
            Some(assets.seed.held),
            assets.golden.map(|golden| golden.held),
        ];
        for (index, desc) in self.descriptors.iter().enumerate() {
            if desc.number < 3
                || !media.contains(&Some(desc.object))
                || self.descriptors[..index]
                    .iter()
                    .any(|entry| entry.number == desc.number || entry.object == desc.object)
            {
                return Err(Refusal::Assets);
            }
        }
        Ok(())
    }

    fn arguments(&self, peak: &Peak, assets: &Assets) -> Result<Vec<String>> {
        self.check_slots(peak, assets)?;
        const MIB: u64 = 1 << 20;
        let mut args = [
            "-no-user-config",
            "-nodefaults",
            "-display",
            "none",
            "-serial",
            "none",
            "-parallel",
            "none",
            "-monitor",
            "none",
            "-accel",
            "kvm",
            "-S",
            "-netdev",
            NETWORK,
            "-device",
            "virtio-net-pci,netdev=arxnet0",
            "-device",
            "virtio-serial-pci,id=arxserial",
        ]
        .map(str::to_owned)
        .to_vec();
        args.extend([
            "-machine".into(), format!("{MACHINE},pflash0=code,pflash1=vars"),
            "-smp".into(), peak.vcpus.to_string(), "-m".into(), format!("{}M", peak.guest_bytes / MIB),
            "-qmp".into(), format!("unix:{},server=on,wait=off", self.qmp),
            "-chardev".into(), format!("socket,id=arxguest,path={},server=on,wait=off", self.guest),
            "-device".into(), format!("virtserialport,bus=arxserial.0,chardev=arxguest,id={GUEST_PORT_ID},name={GUEST_PORT}"),
        ]);
        block(&mut args, "raw", "code", &self.code, true, None);
        block(&mut args, "raw", "vars", &self.vars, false, None);
        if let Some(golden) = &self.golden {
            block(
                &mut args,
                "qcow2",
                "golden",
                golden,
                true,
                Some(serde_json::Value::Null),
            );
        }
        let backing = self
            .golden
            .as_ref()
            .map_or(serde_json::Value::Null, |_| serde_json::json!("golden"));
        block(
            &mut args,
            "qcow2",
            "guestdisk",
            &self.disk,
            false,
            Some(backing),
        );
        block(&mut args, "raw", "seed", &self.seed, true, None);
        args.extend(
            [
                "-device",
                "virtio-blk-pci,drive=guestdisk,bootindex=1",
                "-device",
                "ide-cd,drive=seed,bus=ide.0",
            ]
            .map(str::to_owned),
        );
        Ok(args)
    }
}

fn absolute_slot(path: &str) -> bool {
    path.strip_prefix('/').is_some_and(|components| {
        path.len() <= 4095
            && !path.contains([',', ':', '\\'])
            && !path.chars().any(char::is_control)
            && components
                .split('/')
                .all(|part| !matches!(part, "" | "." | ".."))
    })
}

fn block(
    args: &mut Vec<String>,
    driver: &str,
    node: &str,
    path: &str,
    read_only: bool,
    backing: Option<serde_json::Value>,
) {
    let mut spec = serde_json::json!({
        "driver": driver, "node-name": node, "read-only": read_only,
        "file": { "driver": "file", "filename": path, "read-only": read_only },
    });
    if let Some(backing) = backing {
        spec["backing"] = backing;
    }
    args.extend(["-blockdev".into(), spec.to_string()]);
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Binding {
    pub(crate) owner: Owner,
    pub(crate) subject: BootSubject,
    pub(crate) recipe: RecipePin,
    pub(crate) assets: Assets,
    pub(crate) claim: Claim,
    pub(crate) peak: Peak,
    pub(crate) hierarchy: Hierarchy,
    pub(crate) issuer_epoch: Id,
    pub(crate) activity_source: Id,
    pub(crate) validity: Validity,
    pub(crate) network: NetworkSubject,
    pub(crate) plan: Plan,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Check {
    Reserve,
    Exec,
    Resume,
    Running,
}

#[derive(Clone, Copy)]
pub(crate) struct Child {
    /// Held process identity including birth, never a PID alone.
    pub(crate) identity: Id,
    pub(crate) leaf: FileIdentity,
    pub(crate) uids: [u32; 4],
    pub(crate) gids: [u32; 4],
    pub(crate) kvm_probe_process: Id,
    pub(crate) kvm_api: u32,
    pub(crate) rights: Rights,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Rights {
    /// Standard rights, empty capabilities and supplemental groups, NNP and
    /// fair-class scheduling. Changing credentials, affinity, the scheduler,
    /// cgroup membership or control files is fenced.
    Confined,
    Unknown,
}

impl Child {
    fn check(self, binding: &Binding, held: Id) -> Result<()> {
        if self.identity != held
            || self.leaf != binding.hierarchy.leaf()?
            || self.uids != [binding.owner.uid; 4]
            || self.gids != [binding.owner.primary_gid; 4]
            || self.rights != Rights::Confined
            || self.kvm_probe_process != held
            || self.kvm_api != 12
        {
            return Err(Refusal::Child);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum ChannelCustody {
    /// Attempt-private distinct endpoints, with exclusive peer and same-UID
    /// exclusion. The protocol cannot mutate devices or network listeners.
    Exclusive,
    Unproved,
}

#[derive(Clone)]
pub(crate) struct Channels {
    pub(crate) qmp_endpoint: Id,
    pub(crate) guest_endpoint: Id,
    pub(crate) peer: Option<Id>,
    pub(crate) custody: ChannelCustody,
    pub(crate) publication_disabled: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EndpointBinding {
    pub(crate) monitor: Id,
    pub(crate) guest: Id,
}

#[derive(Clone, Copy)]
pub(crate) struct PausedProof {
    pub(crate) process: Id,
    pub(crate) peer: Id,
    /// Bounded query-accelerators followed by query-status on this peer.
    pub(crate) kvm_present_enabled: bool,
    pub(crate) non_running_prelaunch: bool,
}

#[derive(Clone)]
pub(crate) struct Snapshot {
    /// Re-derived from protected enrollment, the pending operation, the
    /// original held objects and charged writer state. A failure to prove
    /// true host root, uninterrupted custody, or writer exclusions refuses
    /// the snapshot rather than returning a partial view.
    pub(crate) binding: Binding,
    pub(crate) host: HostSample,
    pub(crate) stamp: Stamp,
    pub(crate) idle: Option<Idle>,
    pub(crate) storage: StorageSample,
    pub(crate) network: Option<NetworkReceipt>,
    pub(crate) channels: Channels,
    pub(crate) argv: Vec<String>,
    pub(crate) descriptors: Vec<Descriptor>,
    pub(crate) child: Option<Child>,
    pub(crate) paused: Option<PausedProof>,
}

impl Snapshot {
    fn verify_child(&self, check: Check, child: Option<Id>) -> Result<()> {
        if check == Check::Reserve {
            return Ok(());
        }
        let child = child.ok_or(Refusal::Child)?;
        self.child
            .ok_or(Refusal::Child)?
            .check(&self.binding, child)?;
        if self.host.child_affinity.is_none() {
            return Err(Refusal::Child);
        }
        let expected_peer = (check != Check::Exec).then_some(child);
        if self.channels.peer != expected_peer {
            return Err(Refusal::Network);
        }
        if check == Check::Resume {
            let paused = self.paused.ok_or(Refusal::Paused)?;
            if paused.process != child
                || paused.peer != self.channels.qmp_endpoint
                || !paused.kvm_present_enabled
                || !paused.non_running_prelaunch
            {
                return Err(Refusal::Paused);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Gate {
    Exec,
    Resume,
}

/// Move-only final check. The receiver checks it after every potentially
/// blocking handoff, at release under the dispatch/writer fence.
pub(crate) struct ReleaseGate {
    previous: ClockReading,
    captures: Captures,
    deadline: TimePair,
    watchdog: TimePair,
}

pub(crate) struct Released(ClockReading);

impl ReleaseGate {
    /// The adapter uses this deadline for the independent runtime quiescence
    /// watchdog before authorizing continuation.
    pub(crate) fn watchdog(&self) -> TimePair {
        self.watchdog
    }

    pub(crate) fn authorize(self, now: ClockReading) -> Result<Released> {
        if now.utc_ms < self.previous.utc_ms || now.monotonic < self.previous.monotonic {
            return Err(Refusal::Deadline);
        }
        before(now, self.deadline)?;
        self.captures.check(now)?;
        Ok(Released(now))
    }
}

pub(crate) enum Dispatch {
    Sent(Released),
    Refused(Refusal),
    Uncertain,
}

#[derive(Clone, Copy)]
pub(crate) struct GuestAck {
    pub(crate) subject: BootSubject,
    pub(crate) endpoint: Id,
    pub(crate) captured: Stamp,
}

#[derive(Clone, Copy)]
pub(crate) enum StopProof {
    Closed(ClosedAttempt),
    Unconfirmed,
}

#[derive(Clone, Copy)]
pub(crate) enum ChildClosure {
    NeverPlaced,
    Reaped(Id),
}

#[derive(Clone, Copy)]
pub(crate) struct ClosedAttempt {
    pub(crate) child: ChildClosure,
    pub(crate) empty_leaf: Option<FileIdentity>,
    pub(crate) closed_endpoints: Option<EndpointBinding>,
    pub(crate) workers_joined: bool,
    pub(crate) forced: bool,
}

impl ClosedAttempt {
    fn check(self, binding: &Binding, child: Option<Id>, endpoints: EndpointBinding) -> Result<()> {
        let child_matches = match (child, self.child) {
            (Some(held), ChildClosure::Reaped(actual)) => held == actual,
            // A partial placement may have needed a reap. The supervisor
            // proves attribution against the unique pending attempt journal.
            (None, _) => true,
            _ => false,
        };
        if !child_matches
            || self.empty_leaf != Some(binding.hierarchy.leaf()?)
            || self.closed_endpoints != Some(endpoints)
            || !self.workers_joined
        {
            return Err(Refusal::CleanupUnconfirmed);
        }
        Ok(())
    }
}

/// Trusted installed-supervisor adapter. A guard owns the protected issuer,
/// ledger and storage-writer custody plus original assets, cgroups, channels
/// and child. Each effect uses the same held objects. Guard loss or abandonment
/// leaves any durable reservation charged and recoverable by the supervisor.
/// An implementation must never release a guest on a path bypassing this guard.
pub(crate) trait LinuxFence: HeldControls {
    fn now(&self) -> ClockReading;
    /// Checks installed enablement, protected owner eligibility, operation
    /// phase/cancellation, the same issuer and both writer exclusions. Samples
    /// the rooted cgroup path, same-context child rights, claim headroom, idle
    /// from its original source and peer/held asset custody at this gate.
    fn snapshot(&mut self, stage: Check) -> Result<Snapshot>;
    /// Reports fstat, access flags and fs-verity measured on the original
    /// descriptor, with protected anchor custody. Read from offset zero
    /// without changing the child's file offset; never reopen by pathname.
    fn held_immutable(&self, role: VerityRole) -> Result<(HeldImmutable, impl Read)>;
    /// Last live fence after blocking reads. Verify writer/ledger revisions,
    /// original child, assets, storage headroom, channels, host topology and controller constraints
    /// still match, then read qualified owner activity again. Cancellation
    /// and writer turnover serialize with release across both calls.
    fn final_idle(&mut self, binding: &Binding, snapshot: &Snapshot) -> Result<Idle>;
    /// Atomically records the operation and charge under the global host slot,
    /// including live, pending and quarantined attempts from prior epochs.
    /// Replay returns its existing disposition without allocating or spawning.
    fn reserve(&mut self, binding: &Binding) -> std::result::Result<(), AdmissionError>;
    /// Place only the trusted gated bootstrap in the original configured leaf.
    fn place_bootstrap(&mut self, binding: &Binding) -> Result<Id>;
    /// Write ahead before attempting any release. A crash here leaves a
    /// charged attempt with the exact child identity for reconciliation.
    fn journal_gate(&mut self, child: Id, gate: Gate) -> Result<()>;
    /// Release against the original child only. Exec uses the original held
    /// image; all loaded objects are proved on the same paused child before
    /// resume. Authorize at the effect, after blocking waits. EOF aborts.
    /// "Refused" means definitively no release; uncertainty retains custody.
    fn release_gate(&mut self, child: Id, gate: Gate, permit: ReleaseGate) -> Dispatch;
    fn guest_ack(&mut self) -> Result<Option<GuestAck>>;
    /// Quiesce even if called without a child identity (placement may have
    /// failed midway). Do not signal a sibling or use a reused PID.
    fn quiesce(&mut self, binding: &Binding, child: Option<Id>) -> StopProof;
    /// Atomically settle disposition and the charged claim under both writer
    /// exclusions. Ambiguous commits remain charged until reconciled.
    fn settle(&mut self, binding: &Binding, disposition: Disposition) -> Result<()>;
    /// Renew a live independent watchdog with the evidence deadline; an expired
    /// or fired watchdog cannot be rearmed for this attempt.
    fn renew_watchdog(&mut self, child: Id, deadline: TimePair) -> Result<()>;
}

struct LiveCheck {
    limits: Limits,
    permit: ReleaseGate,
}

struct Attempt<F> {
    fence: F,
    binding: Box<Binding>,
    endpoint: EndpointBinding,
    policy: VmPolicy,
    previous: ClockReading,
    previous_idle: Option<Idle>,
    child: Option<Id>,
    state: State,
}

impl<F: LinuxFence> Attempt<F> {
    fn check(&mut self, check: Check) -> Result<LiveCheck> {
        let before_reads = self.fence.now();
        let snapshot = self.fence.snapshot(check)?;
        self.verify_binding(&snapshot)?;
        if check == Check::Exec {
            self.binding.assets.verify_boot_bytes(&self.fence)?;
        }
        snapshot.verify_child(check, self.child)?;
        snapshot.storage.check(&self.binding.peak)?;
        let host = &snapshot.host;
        let resources = ResourceCheck::new(
            host,
            &self.binding.peak,
            self.policy,
            self.binding.recipe.max_ram,
        )?;
        resources.check(&self.fence, &self.binding.hierarchy)?;
        if check != Check::Reserve {
            resources
                .limits
                .verify(&self.fence, self.binding.hierarchy.leaf()?)?;
        }
        let idle = snapshot.idle.ok_or(Refusal::IdleUnverified)?;
        let final_idle = self.fence.final_idle(&self.binding, &snapshot)?;
        let now = self.fence.now();
        let receipt = snapshot.network.ok_or(Refusal::Network)?;
        self.binding
            .validity
            .check(before_reads, self.previous, check)?;
        self.binding.validity.check(now, before_reads, check)?;
        receipt.check(&self.binding, now)?;
        idle.check(&self.binding, now)?;
        final_idle.check(&self.binding, now)?;
        if !idle.follows(self.previous_idle.unwrap_or(idle)) || !final_idle.follows(idle) {
            return Err(Refusal::IdleUnverified);
        }
        let mut captures = Captures::one(Stamp {
            monotonic: before_reads.monotonic,
            utc_ms: Some(before_reads.utc_ms),
        });
        for stamp in [
            snapshot.stamp,
            idle.source_capture,
            final_idle.source_capture,
        ] {
            captures.include(stamp);
        }
        captures.check(now)?;
        self.previous = now;
        self.previous_idle = Some(final_idle);
        let deadline = self.binding.validity.deadline(check).min(receipt.expires);
        // Quiesce by the first live evidence expiry, even if the worker stalls.
        let freshness = TimePair {
            monotonic: captures
                .earliest
                .checked_add(FRESHNESS + Duration::from_nanos(1))
                .ok_or(Refusal::Deadline)?,
            utc_ms: captures
                .utc_min
                .unwrap_or(now.utc_ms)
                .checked_add(FRESHNESS_MS + 1)
                .ok_or(Refusal::Deadline)?,
        };
        let watchdog = self
            .binding
            .validity
            .deadline(Check::Running)
            .min(receipt.expires)
            .min(freshness);
        let permit = ReleaseGate {
            previous: now,
            captures,
            deadline,
            watchdog,
        };
        Ok(LiveCheck {
            limits: resources.limits,
            permit,
        })
    }

    fn verify_binding(&self, snapshot: &Snapshot) -> Result<()> {
        let held = &self.binding;
        if &snapshot.binding != held.as_ref()
            || !held.owner.eligible()
            || !matches!(
                held.subject.action,
                Action::Clone | Action::Start | Action::SealTemplate
            )
        {
            return Err(Refusal::Binding);
        }
        if held.hierarchy.boot != held.network.host_boot
            || held.recipe.digest != held.network.recipe
        {
            return Err(Refusal::Network);
        }
        held.assets.check()?;
        if !snapshot.channels.publication_disabled
            || snapshot.channels.custody != ChannelCustody::Exclusive
            || snapshot.channels.qmp_endpoint != self.endpoint.monitor
            || snapshot.channels.guest_endpoint != self.endpoint.guest
            || self.endpoint.monitor == self.endpoint.guest
            || snapshot.argv != held.plan.arguments(&held.peak, &held.assets)?
            || snapshot.descriptors != held.plan.descriptors
        {
            return Err(Refusal::Network);
        }
        Ok(())
    }

    fn dispatch(&mut self, gate: Gate, check: Check) -> Result<()> {
        let child = self.child.ok_or(Refusal::Child)?;
        self.fence.journal_gate(child, gate)?;
        let permit = self.check(check)?.permit;
        match self.fence.release_gate(child, gate, permit) {
            Dispatch::Sent(Released(released_at)) => {
                self.previous = released_at;
                Ok(())
            }
            Dispatch::Refused(reason) => Err(reason),
            Dispatch::Uncertain => {
                let _ = self.fence.quiesce(&self.binding, self.child);
                self.state = State::Quarantined;
                Err(Refusal::CleanupUnconfirmed)
            }
        }
    }

    fn stop(&mut self, dirty: bool) -> Result<()> {
        match self.state {
            State::Stopped(_) | State::Settled(_) => return Ok(()),
            State::Quarantined => return Err(Refusal::CleanupUnconfirmed),
            _ => (),
        }
        self.state = State::Quarantined;
        let StopProof::Closed(proof) = self.fence.quiesce(&self.binding, self.child) else {
            return Err(Refusal::CleanupUnconfirmed);
        };
        proof.check(&self.binding, self.child, self.endpoint)?;
        let disposition = if dirty || proof.forced {
            Disposition::Dirty
        } else {
            Disposition::Released
        };
        self.state = State::Stopped(disposition);
        Ok(())
    }

    fn settle(&mut self) -> Result<Disposition> {
        match self.state {
            State::Stopped(disposition) => {
                self.state = State::Quarantined;
                self.fence.settle(&self.binding, disposition)?;
                self.state = State::Settled(disposition);
                Ok(disposition)
            }
            State::Settled(disposition) => Ok(disposition),
            _ => Err(Refusal::CleanupUnconfirmed),
        }
    }

    fn abort(&mut self) {
        if self.stop(true).is_ok() {
            let _ = self.settle();
        }
    }

    fn refresh(&mut self, resumed_at: ClockReading) -> Result<bool> {
        // Sample readiness before the live recheck, so a blocking guest
        // channel read cannot launder the age of any of the live evidence.
        let ack = self.fence.guest_ack()?;
        let live = self.check(Check::Running)?;
        let child = self.child.ok_or(Refusal::Child)?;
        self.fence.renew_watchdog(child, live.permit.watchdog())?;
        let now = self.fence.now();
        before(now, live.permit.watchdog())?;
        live.permit.authorize(now)?;
        let Some(ack) = ack else { return Ok(false) };
        Captures::one(ack.captured).check(now)?;
        if ack.subject != self.binding.subject
            || ack.endpoint != self.endpoint.guest
            || ack.captured.monotonic < resumed_at.monotonic
            || ack
                .captured
                .utc_ms
                .is_some_and(|utc| utc < resumed_at.utc_ms)
        {
            return Err(Refusal::Binding);
        }
        Ok(true)
    }
}

#[derive(Clone, Copy)]
enum State {
    Reserved,
    Paused,
    Resumed(ClockReading),
    Stopped(Disposition),
    Settled(Disposition),
    Quarantined,
}

pub(crate) struct AdmissionAuthority<F>(Attempt<F>);

pub(crate) struct LinuxSession<F>(Attempt<F>);

pub(crate) struct LinuxTest<F>(std::marker::PhantomData<F>);

impl<F: LinuxFence> LinuxTest<F> {
    pub(crate) fn new() -> Self {
        Self(std::marker::PhantomData)
    }

    pub(crate) fn reserve(
        fence: F,
        binding: Box<Binding>,
        endpoint: EndpointBinding,
        policy: VmPolicy,
    ) -> std::result::Result<AdmissionAuthority<F>, AdmissionError> {
        let previous = fence.now();
        let mut attempt = Attempt {
            fence,
            binding,
            endpoint,
            policy,
            previous,
            previous_idle: None,
            child: None,
            state: State::Reserved,
        };
        let live = attempt.check(Check::Reserve)?;
        let leaf = attempt.binding.hierarchy.leaf()?;
        attempt.fence.reserve(&attempt.binding)?;
        let setup = (|| {
            live.limits.install(&mut attempt.fence, leaf)?;
            attempt
                .check(Check::Reserve)?
                .permit
                .authorize(attempt.fence.now())?;
            attempt.fence.place_bootstrap(&attempt.binding)
        })();
        match setup {
            Ok(child) => {
                attempt.child = Some(child);
                Ok(AdmissionAuthority(attempt))
            }
            Err(reason) => {
                attempt.abort();
                Err(reason.into())
            }
        }
    }
}

impl<F: LinuxFence> ContainmentBackend for LinuxTest<F> {
    type Authority = AdmissionAuthority<F>;
    type Session = LinuxSession<F>;

    fn start(&mut self, authority: Self::Authority) -> Result<Self::Session> {
        let AdmissionAuthority(mut attempt) = authority;
        if let Err(reason) = attempt.dispatch(Gate::Exec, Check::Exec) {
            attempt.abort();
            return Err(reason);
        }
        attempt.state = State::Paused;
        Ok(LinuxSession(attempt))
    }

    fn resume(session: &mut Self::Session) -> Result<()> {
        let attempt = &mut session.0;
        if !matches!(attempt.state, State::Paused) {
            return Err(Refusal::Spent);
        }
        if let Err(reason) = attempt.dispatch(Gate::Resume, Check::Resume) {
            attempt.abort();
            return Err(reason);
        }
        attempt.state = State::Resumed(attempt.previous);
        Ok(())
    }

    fn ready(session: &mut Self::Session) -> Result<bool> {
        let attempt = &mut session.0;
        let State::Resumed(resumed_at) = attempt.state else {
            return Ok(false);
        };
        let result = attempt.refresh(resumed_at);
        if result.is_err() {
            attempt.abort();
        }
        result
    }

    fn stop(session: &mut Self::Session) -> Result<()> {
        session.0.stop(false)
    }

    fn release(session: &mut Self::Session) -> Result<Disposition> {
        session.0.settle()
    }
}

#[cfg(test)]
mod tests;
