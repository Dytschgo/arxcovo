//! The standard service creates its ordinary runtime from a stripped thread.
#![forbid(unsafe_code)]

use super::{ExitCode, run_ordinary};
use crate::service::{
    config::Rights,
    layout, native,
    release_manifest::{ReleaseError, Verified},
};
use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{PROC_SUPER_MAGIC, fstatfs},
    io::Errno,
    process::{Pid, PidfdFlags, getpid, pidfd_open},
    thread::{
        CapabilitySet, CapabilitySets, capabilities, capabilities_secure_bits,
        capability_is_in_ambient_set, capability_is_in_bounding_set, gettid, no_new_privs,
        set_capabilities,
    },
};
use std::{
    fs::{File, read_dir},
    io::Read,
    sync::mpsc::{Receiver, SyncSender, sync_channel},
    time::{Duration, Instant},
};

/// The ordinary credential set: `CAP_SETUID`, `CAP_SETGID` and `CAP_CHOWN`.
/// Every serving thread holds at most these, and D2-1 installed exactly this
/// bound, so `dispatch_checked` never reads it as Admin either.
pub(crate) const ORDINARY_MASK: u64 = 0xc1;
/// The D2-2 installed standard bound (ADR 0101 S1): the ordinary set plus
/// `CAP_SETPCAP`, which only the original main TID may hold, and only until
/// it closes the one launch slot.
const SERVICE_MASK: u64 = ORDINARY_MASK | CapabilitySet::SETPCAP.bits();
const LAUNCH_BOUND: u64 = SERVICE_MASK | CapabilitySet::SETPCAP.bits();
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
pub(in crate::service) struct LiveProfile {
    sets: CapabilitySets,
    bounding: u64,
    ambient: u64,
    no_new_privileges: bool,
    securebits: u32,
}

/// Only the kernel observations, credential writes and runtime boundary are
/// replaceable by tests. Both paths use the same dispatch, clone and release.
pub(super) trait Entry: Clone + Send + 'static {
    type MainPin;
    const BOUND: u64;
    fn prepare_service(&self) -> Result<(), ExitCode> {
        // Service-only process: ensure no temporary socket/journal is exposed.
        crate::unix_ffi::umask(0o077);
        native::require_service_identity().map_err(|_| ExitCode::Permissions)
    }
    fn inventory(&self, layout: &layout::Layout) -> Result<Rights, layout::Error> {
        native::read_service_rights(layout)
    }
    /// ADR 0101 L1311–1316: the running `arxd` against both compiled pins
    /// and the root-owned `release.sha256`, on the initial main thread
    /// before any clone, activation receipt or runtime. Tests replace only
    /// this observation, so they need no release binary or bypass.
    fn verify_release(&self) -> Result<Verified, ReleaseError> {
        crate::service::release_manifest::verify_running_arxd()
    }
    fn pin_main(&self) -> Result<(Pid, Self::MainPin)>;
    fn profile(&self) -> Result<LiveProfile>;
    fn set(&self, expected: CapabilitySets) -> Result<()>;
    /// Installs the inherited supervisor filter on the single-threaded main
    /// TID. The handoff refuses startup unless this succeeds.
    fn install_seccomp(&self) -> Result<()>;
    fn roster(&self) -> Result<Vec<Pid>>;
    fn status(&self, tid: Pid) -> Result<String>;
    fn release(&self, channel: &SyncSender<()>) -> Result<()> {
        Ok(channel.send(())?)
    }
    /// ADR 0101 S1: whether this activation may keep P8 on its original main TID and serve
    /// the one launch slot. Entries must opt in explicitly.
    fn launch_eligible(&self) -> bool {
        false
    }
    /// Arms the main TID's exec monitor before the first ordinary clone. `false` (perf
    /// denied or unsupported) closes the slot permanently; it never blocks readiness.
    fn arm_main_monitor(&self) -> bool {
        false
    }
    /// Eligible activations only: creates the sealed snapshot and slot on the single main
    /// TID before the first clone and publishes the launch port. Returns the main TID's slot
    /// loop and the ordinary thread's completion signal (a drop guard, independent of any
    /// port clone).
    fn launch_slot(&self, _main: Pid, _release: Verified) -> Result<LaunchSlot> {
        anyhow::bail!("this activation has no launch slot")
    }
    /// The runtime boundary: the activation receipt, Tokio and the
    /// application, carrying the release this process verified.
    fn enter(&self, rights: Rights, release: Verified) -> ExitCode;
}

/// An eligible activation's slot: the main TID's loop and the ordinary thread's signal.
pub(crate) struct LaunchSlot {
    pub(crate) serve: Box<dyn FnOnce() -> ExitCode>,
    pub(crate) finish: Box<dyn FnOnce(ExitCode) + Send>,
}

#[derive(Clone)]
pub(super) struct Kernel;

impl Entry for Kernel {
    type MainPin = std::os::fd::OwnedFd;
    const BOUND: u64 = SERVICE_MASK;

    fn pin_main(&self) -> Result<(Pid, Self::MainPin)> {
        let main = gettid();
        ensure!(
            main == getpid(),
            "service entry is not the original main thread"
        );
        Ok((main, pidfd_open(main, PidfdFlags::NONBLOCK)?))
    }

    fn profile(&self) -> Result<LiveProfile> {
        read_profile()
    }

    fn set(&self, expected: CapabilitySets) -> Result<()> {
        Ok(set_capabilities(None, expected)?)
    }

    fn install_seccomp(&self) -> Result<()> {
        #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
        {
            crate::service::supervisor_seccomp::install_supervisor_filter()
                .context("supervisor seccomp filter")?;
            Ok(())
        }
        #[cfg(not(all(target_arch = "x86_64", target_pointer_width = "64")))]
        {
            anyhow::bail!("the supervisor seccomp filter supports only x86-64")
        }
    }

    fn roster(&self) -> Result<Vec<Pid>> {
        roster(2)
    }

    fn status(&self, tid: Pid) -> Result<String> {
        status(tid)
    }

    fn enter(&self, rights: Rights, release: Verified) -> ExitCode {
        run_ordinary(rights, release)
    }

    // Only a private activation with the installed P0 provisioning port can
    // ever launch. Do not require a stage or wait for a manager response here.
    #[cfg(all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    fn launch_eligible(&self) -> bool {
        crate::vm::linux_storage::native::installed::HostStorageProducers::launch_capable()
    }

    #[cfg(all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    fn arm_main_monitor(&self) -> bool {
        crate::service::linux_test_installed::launch::arm_main_monitor()
    }

    #[cfg(all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    fn launch_slot(&self, main: Pid, release: Verified) -> Result<LaunchSlot> {
        crate::service::linux_test_installed::launch::launch_slot(main, release)
    }
}

/// Select from the kernel profile and require the protected inventory to
/// agree. `release` is this process's own verified release; both dispatch
/// paths hand it to the runtime unchanged.
pub(super) fn run<E: Entry>(inventory: Rights, release: Verified, entry: E) -> ExitCode {
    let Ok(live) = entry.profile() else {
        return ExitCode::Layout;
    };
    dispatch_checked(inventory, live, E::BOUND, |rights| match rights {
        Rights::Standard => handoff(live.bounding, release, entry).unwrap_or(ExitCode::Layout),
        Rights::Admin => entry.enter(Rights::Admin, release),
    })
}

/// The post-stop's profile gate. A standard post-stop drops `CAP_SETPCAP`
/// from its own effective and permitted sets and reads the drop back before
/// any cleanup, so `stop-cleanup` never retains P8 (ADR 0101 D2-2).
pub(in crate::service) fn check_stop(
    inventory: Rights,
    mut observe: impl FnMut() -> Result<LiveProfile>,
    set: impl FnOnce(CapabilitySets) -> Result<()>,
) -> ExitCode {
    let Ok(live) = observe() else {
        return ExitCode::Layout;
    };
    dispatch_checked(inventory, live, Kernel::BOUND, |rights| match rights {
        Rights::Standard => match strip_setpcap(Kernel::BOUND, observe, set) {
            Ok(()) => ExitCode::Clean,
            Err(_) => ExitCode::Layout,
        },
        Rights::Admin => ExitCode::Clean,
    })
}

/// The kernel credential write `stop-cleanup` uses for its P8 drop.
pub(in crate::service) fn set_own_capabilities(expected: CapabilitySets) -> Result<()> {
    Ok(set_capabilities(None, expected)?)
}

fn dispatch_checked(
    inventory: Rights,
    live: LiveProfile,
    installed_bound: u64,
    enter: impl FnOnce(Rights) -> ExitCode,
) -> ExitCode {
    let actual = if live.no_new_privileges {
        if standard_capabilities(live, installed_bound).is_err() {
            return ExitCode::Layout;
        }
        Rights::Standard
    } else if live.securebits == 0
        // Never treat any standard bound as Admin, including the ordinary
        // one after the installed bound rises beyond it.
        && live.bounding != ORDINARY_MASK
        && live.bounding != installed_bound
        && live.bounding != LAUNCH_BOUND
        && live.sets.permitted.bits() & !live.bounding == 0
        && live.sets.permitted.contains(live.sets.effective)
    {
        Rights::Admin
    } else {
        return ExitCode::Layout;
    };
    if actual == inventory {
        enter(actual)
    } else {
        ExitCode::Config
    }
}

fn handoff(bound: u64, verified: Verified, entry: impl Entry) -> Result<ExitCode> {
    let (main, _main) = entry.pin_main()?;
    // The P0 probe has its own five-second connect budget. The ordinary handoff
    // budget starts after it, so a slow probe cannot expire the handoff.
    let mut eligible = entry.launch_eligible();
    let by = Instant::now() + TIMEOUT;
    let prepare = if eligible {
        clear_effective_setpcap
    } else {
        prepare_main
    };
    prepare(
        main,
        bound,
        &mut || entry.roster(),
        &mut || entry.profile(),
        &mut |expected| entry.set(expected),
    )?;
    // Still the verified single main TID: every later thread, worker and
    // child inherits the filter. No thread exists unless this succeeds.
    entry.install_seccomp()?;
    // The main TID's monitor is armed before any ordinary clone. A denial closes the slot
    // for this activation: P8 goes before the clone and readiness never waits on perf.
    if eligible && !entry.arm_main_monitor() {
        strip_setpcap(bound, || entry.profile(), |expected| entry.set(expected))?;
        eligible = false;
    }
    let initial = entry.status(main)?;
    ensure!(
        main_status(&initial, bound, eligible),
        "main thread service credentials"
    );
    let groups = exactly(&initial, "Groups:").context("missing service supplementary groups")?;
    // The sealed `DONTFORK` snapshot and the slot exist before the first clone.
    let slot = if eligible {
        entry.launch_slot(main, verified).ok()
    } else {
        None
    };
    // A failed TEST slot must not gate ordinary startup. As with a monitor
    // denial, prove the main TID is closed before cloning any worker.
    if eligible && slot.is_none() {
        strip_setpcap(bound, || entry.profile(), |expected| entry.set(expected))?;
        eligible = false;
        ensure!(
            main_status(&entry.status(main)?, bound, false),
            "main thread credentials after launch slot failure"
        );
    }
    let (serve, finish) = match slot {
        Some(LaunchSlot { serve, finish }) => (Some(serve), Some(finish)),
        None => (None, None),
    };

    let (ack, checked) = sync_channel(1);
    let (release, admitted) = sync_channel(1);
    let worker = entry.clone();
    let thread = std::thread::Builder::new()
        .name("arxd-ordinary".into())
        .spawn(move || {
            let code = first_ordinary(
                &ack,
                &admitted,
                || {
                    strip_setpcap(bound, || worker.profile(), |expected| worker.set(expected))?;
                    Ok(gettid())
                },
                || worker.enter(Rights::Standard, verified),
            );
            if let Some(finish) = finish {
                finish(code);
            }
            code
        })?;
    let first = checked.recv_timeout(by.saturating_duration_since(Instant::now()))??;
    let before = verified_handoff_roster(
        (main, eligible),
        first,
        || entry.roster(),
        |tid| entry.status(tid),
        groups,
        bound,
    )?;
    ensure!(
        entry.roster()? == before && Instant::now() < by,
        "ordinary handoff expired or changed"
    );
    // The bootstrap barrier held: the shipping trace's `handoff` success edge.
    crate::service::trace_marker::arxcovo_trace_handoff();
    entry.release(&release)?;
    // An eligible main TID serves the slot instead of joining; the ordinary thread's
    // return, through its guard, ends the loop with the slot closed.
    let joined = |thread: std::thread::JoinHandle<ExitCode>| {
        thread
            .join()
            .map_err(|_| anyhow::anyhow!("ordinary service thread failed"))
    };
    match serve {
        None => joined(thread),
        Some(serve) => {
            let code = serve();
            joined(thread)?;
            Ok(code)
        }
    }
}

fn verified_handoff_roster(
    (main, eligible): (Pid, bool),
    first: Pid,
    observe: impl FnOnce() -> Result<Vec<Pid>>,
    read_status: impl Fn(Pid) -> Result<String>,
    groups: &str,
    bound: u64,
) -> Result<Vec<Pid>> {
    let mut expected = [main, first];
    expected.sort_unstable_by_key(|tid| tid.as_raw_pid());
    let before = observe()?;
    ensure!(
        first != main && before == expected,
        "ordinary service roster"
    );
    for tid in expected {
        let status = read_status(tid)?;
        ensure!(
            main_status(&status, bound, eligible && tid == main)
                && exactly(&status, "Groups:") == Some(groups),
            "ordinary service credentials"
        );
    }
    Ok(before)
}

fn first_ordinary(
    ack: &SyncSender<Result<Pid>>,
    admitted: &Receiver<()>,
    drop_and_verify: impl FnOnce() -> Result<Pid>,
    ordinary: impl FnOnce() -> ExitCode,
) -> ExitCode {
    let result = drop_and_verify();
    let ready = result.is_ok();
    if ack.send(result).is_ok() && ready && admitted.recv_timeout(TIMEOUT).is_ok() {
        ordinary()
    } else {
        ExitCode::Layout
    }
}

fn roster(limit: usize) -> Result<Vec<Pid>> {
    let mut tids = Vec::new();
    let directory = File::open("/proc/self/task")?;
    ensure!(
        fstatfs(&directory)?.f_type == PROC_SUPER_MAGIC,
        "service task roster procfs"
    );
    for entry in read_dir(format!(
        "/proc/self/fd/{}",
        std::os::fd::AsRawFd::as_raw_fd(&directory)
    ))?
    .take(limit + 1)
    {
        let tid = entry?
            .file_name()
            .to_str()
            .context("service thread ID")?
            .parse::<i32>()?;
        tids.push(Pid::from_raw(tid).context("service thread ID")?);
    }
    ensure!(
        !tids.is_empty() && tids.len() <= limit,
        "service thread roster bound"
    );
    tids.sort_unstable_by_key(|tid| tid.as_raw_pid());
    Ok(tids)
}

/// No live, eligible slot exists for this activation.
#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LaunchClosed;

#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
impl std::fmt::Display for LaunchClosed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the stock service activation has no actor launch slot")
    }
}

#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
impl std::error::Error for LaunchClosed {}

#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) fn require_actor_launch() -> std::result::Result<(), LaunchClosed> {
    crate::service::linux_test_installed::launch::installed_launch_port()
        .map(|_| ())
        .ok_or(LaunchClosed)
}

/// Closes an eligible launch slot on the original main TID (ADR 0101 S1): removes P8 from
/// the effective and permitted sets and reads both words, the bounding set and the ambient
/// set back. A failed readback leaves the slot unclosed.
#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) fn close_main_slot() -> Result<()> {
    ensure!(gettid() == getpid(), "slot close off the main thread");
    strip_setpcap(Kernel::BOUND, read_profile, set_own_capabilities)
}

/// P0 samples the complete roster under the controller's published revision.
#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) fn verify_closed_roster() -> Result<()> {
    use crate::service::{launch::eligibility, linux_test_installed::launch};
    let source = launch::eligibility_source();
    eligibility::bracket(source, |state| {
        ensure!(
            source.is_none_or(|s| s.main() == std::process::id()),
            "wrong main"
        );
        verify_service_roster(state == eligibility::State::Eligible)
    })
}

/// Only the controller uses this during InTransition, after stripping P8, before
/// it may publish Closed. Observers must always use the stable bracket above.
#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::service) fn verify_stripped_roster() -> Result<()> {
    ensure!(gettid() == getpid(), "slot readback off the main thread");
    verify_service_roster(false)
}

#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
fn verify_service_roster(eligible: bool) -> Result<()> {
    service_roster(eligible, getpid(), || roster(64), status)
}

/// The service roster census, retried only on transient churn (`retry_churn`): a non-main
/// thread whose status vanished mid-census, or a roster that changed between its two reads.
/// A profile, main-thread, procfs or roster-bound refusal returns at once, and the accepted
/// attempt checked every thread of one roster that read back equal.
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
fn service_roster(
    eligible: bool,
    main: Pid,
    mut roster: impl FnMut() -> Result<Vec<Pid>>,
    mut status: impl FnMut(Pid) -> Result<String>,
) -> Result<()> {
    use crate::service::linux_test_installed::peer::{Churn, retry_churn, vanished};
    retry_churn(|| {
        let tids = roster()?;
        ensure!(tids.contains(&main), "missing service main thread");
        let main_text = status(main)?;
        let group =
            exactly(&main_text, "Groups:").context("missing service supplementary groups")?;
        for &tid in &tids {
            let thread = match status(tid) {
                Err(error) if tid != main && vanished(&error) => {
                    return Err(Churn("service thread exited during the census").into());
                }
                thread => thread?,
            };
            ensure!(
                main_status(&thread, SERVICE_MASK, eligible && tid == main)
                    && exactly(&thread, "Groups:") == Some(group),
                "service roster profile"
            );
        }
        let again = roster()?;
        // A missing main thread is never churn, whatever else changed with it.
        ensure!(again.contains(&main), "missing service main thread");
        if again != tids {
            return Err(Churn("service thread roster changed").into());
        }
        Ok(())
    })
}

fn status(tid: Pid) -> Result<String> {
    let status = File::open(format!("/proc/self/task/{tid}/status"))?;
    ensure!(
        fstatfs(&status)?.f_type == PROC_SUPER_MAGIC,
        "service status procfs"
    );
    let mut text = String::new();
    status.take(8193).read_to_string(&mut text)?;
    ensure!(text.len() <= 8192, "service status bound");
    Ok(text)
}

pub(in crate::service) fn read_profile() -> Result<LiveProfile> {
    let sets = capabilities(None)?;
    let mut bounding = 0;
    let mut ambient = 0;
    let mut ended = false;
    for bit in 0..64 {
        let mask = 1_u64 << bit;
        let cap = CapabilitySet::from_bits_retain(mask);
        let (bound, amb) = match (
            capability_is_in_bounding_set(cap),
            capability_is_in_ambient_set(cap),
        ) {
            (Ok(bound), Ok(amb)) => {
                ensure!(!ended, "noncontiguous capability space");
                (bound, amb)
            }
            (Err(Errno::INVAL), Err(Errno::INVAL)) if bit > 8 => {
                ended = true;
                (false, false)
            }
            _ => anyhow::bail!("incomplete kernel capability readback"),
        };
        bounding |= if bound { mask } else { 0 };
        ambient |= if amb { mask } else { 0 };
    }
    Ok(LiveProfile {
        sets,
        bounding,
        ambient,
        no_new_privileges: no_new_privs()?,
        securebits: capabilities_secure_bits()?.bits(),
    })
}

fn standard_capabilities(live: LiveProfile, bound: u64) -> Result<CapabilitySets> {
    ensure!(
        live.no_new_privileges
            && live.securebits == 0
            && live.bounding == bound
            && live.ambient == 0
            && live.sets.inheritable.is_empty()
            && live.sets.permitted.bits() & !bound == 0
            && live.sets.permitted.contains(live.sets.effective),
        "standard service capability profile"
    );
    Ok(live.sets)
}

type Observe<'a, T> = &'a mut dyn FnMut() -> Result<T>;
type Write<'a> = &'a mut dyn FnMut(CapabilitySets) -> Result<()>;

fn prepare_main(
    main: Pid,
    bound: u64,
    observe_roster: Observe<'_, Vec<Pid>>,
    observe_profile: Observe<'_, LiveProfile>,
    set: Write<'_>,
) -> Result<()> {
    ensure!(observe_roster()? == [main], "initial service roster");
    strip_setpcap(bound, observe_profile, set)
}

/// The eligible main TID's preparation (ADR 0101 S1): on the single main TID, clear
/// `CAP_SETPCAP` from the effective set only and read both words back. P8 stays permitted
/// for the slot; no thread ever holds E8.
fn clear_effective_setpcap(
    main: Pid,
    bound: u64,
    observe_roster: Observe<'_, Vec<Pid>>,
    observe_profile: Observe<'_, LiveProfile>,
    set: Write<'_>,
) -> Result<()> {
    ensure!(observe_roster()? == [main], "initial service roster");
    let mut expected = standard_capabilities(observe_profile()?, bound)?;
    ensure!(
        expected.permitted.contains(CapabilitySet::SETPCAP),
        "eligible main thread lacks P8"
    );
    expected.effective.remove(CapabilitySet::SETPCAP);
    set(expected)?;
    ensure!(
        standard_capabilities(observe_profile()?, bound)? == expected,
        "service E8 clear readback"
    );
    Ok(())
}

fn strip_setpcap(
    bound: u64,
    mut observe: impl FnMut() -> Result<LiveProfile>,
    set: impl FnOnce(CapabilitySets) -> Result<()>,
) -> Result<()> {
    let mut expected = standard_capabilities(observe()?, bound)?;
    expected.effective.remove(CapabilitySet::SETPCAP);
    expected.permitted.remove(CapabilitySet::SETPCAP);
    set(expected)?;
    ensure!(
        standard_capabilities(observe()?, bound)? == expected,
        "service SETPCAP drop readback"
    );
    Ok(())
}

/// Closed activation profile. An ordinary or closed main TID has lost P8.
pub(crate) fn supervisor_status(status: &str) -> bool {
    serving_status(status, SERVICE_MASK)
}

/// The eligible original main TID's profile (ADR 0101 S1): the closed profile except that
/// `CAP_SETPCAP` may stay permitted, never effective. Only a census bracketed by a stable
/// `Eligible` snapshot may accept it, and only for the pinned main TID.
pub(crate) fn eligible_main_status(status: &str) -> bool {
    let setpcap = CapabilitySet::SETPCAP.bits();
    let mask = |name| {
        let raw = exactly(status, name)?;
        u64::from_str_radix(raw, 16).ok()
    };
    let (Some(permitted), Some(effective)) = (mask("CapPrm:"), mask("CapEff:")) else {
        return false;
    };
    let without = status.replace(
        &format!("CapPrm:\t{permitted:016x}"),
        &format!("CapPrm:\t{:016x}", permitted & !setpcap),
    );
    effective & setpcap == 0 && serving_status(&without, SERVICE_MASK)
}

fn main_status(status: &str, bound: u64, eligible: bool) -> bool {
    if eligible && bound == SERVICE_MASK {
        eligible_main_status(status)
    } else {
        serving_status(status, bound)
    }
}

fn serving_status(status: &str, bound: u64) -> bool {
    let fields = [
        ("Uid:", "0\t0\t0\t0"),
        ("Gid:", "0\t0\t0\t0"),
        ("NoNewPrivs:", "1"),
        ("CapInh:", "0000000000000000"),
        ("CapAmb:", "0000000000000000"),
    ];
    if !fields
        .into_iter()
        .all(|(name, expected)| exactly(status, name) == Some(expected))
    {
        return false;
    }
    let mask = |name| {
        let raw = exactly(status, name)?;
        (raw.len() == 16
            && raw
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
        .then(|| u64::from_str_radix(raw, 16).ok())
        .flatten()
    };
    if mask("CapBnd:") != Some(bound) {
        return false;
    }
    match (mask("CapPrm:"), mask("CapEff:")) {
        (Some(permitted), Some(effective)) => {
            permitted & !ORDINARY_MASK == 0 && effective & !permitted == 0
        }
        _ => false,
    }
}

fn exactly<'a>(status: &'a str, field: &str) -> Option<&'a str> {
    let mut fields = status.lines().filter_map(|line| line.strip_prefix(field));
    let value = fields.next()?.trim();
    fields.next().is_none().then_some(value)
}

#[cfg(test)]
pub(super) use tests::restart::take_start_probe;

#[cfg(test)]
impl LiveProfile {
    /// `profile` after a capability write of `sets`.
    pub(in crate::service) fn with_sets(profile: Self, sets: CapabilitySets) -> Self {
        Self { sets, ..profile }
    }
}

#[cfg(test)]
pub(in crate::service) fn stop_profile(bound: u64, nnp: bool) -> LiveProfile {
    LiveProfile {
        no_new_privileges: nnp,
        ..tests::live_standard(bound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::linux_test_installed::peer::Churn;

    const CLOSED_STATUS: &str = "Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\nNoNewPrivs:\t1\nCapInh:\t0000000000000000\nCapAmb:\t0000000000000000\nCapBnd:\t00000000000001c1\nCapPrm:\t00000000000000c1\nCapEff:\t0000000000000041\n";

    #[test]
    fn ordinary_work_waits_for_drop_and_explicit_main_thread_release() {
        let (start_drop, wait_to_drop) = sync_channel(1);
        let (ack, checked) = sync_channel(1);
        let (release, admitted) = sync_channel(1);
        let (called, ordinary) = sync_channel(1);
        let worker = std::thread::spawn(move || {
            first_ordinary(
                &ack,
                &admitted,
                || {
                    wait_to_drop.recv_timeout(TIMEOUT)?;
                    Ok(gettid())
                },
                || {
                    called.send(()).unwrap();
                    ExitCode::Clean
                },
            )
        });

        assert!(checked.try_recv().is_err());
        assert!(ordinary.try_recv().is_err());
        start_drop.send(()).unwrap();
        assert_ne!(checked.recv_timeout(TIMEOUT).unwrap().unwrap(), gettid());
        assert!(ordinary.try_recv().is_err());
        release.send(()).unwrap();
        ordinary.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(worker.join().unwrap(), ExitCode::Clean);
    }

    #[test]
    fn failed_credential_readback_runs_no_ordinary_work() {
        let (ack, checked) = sync_channel(1);
        let (release, admitted) = sync_channel(1);
        release.send(()).unwrap();
        let status = first_ordinary(
            &ack,
            &admitted,
            || anyhow::bail!("synthetic credential readback failure"),
            || panic!("ordinary entry ran after failed drop"),
        );
        assert!(checked.recv_timeout(TIMEOUT).unwrap().is_err());
        assert_eq!(status, ExitCode::Layout);
    }

    /// A synthetic verified release; only its identity travels.
    pub(super) fn verified() -> Verified {
        Verified {
            manifest: crate::service::release_manifest::Manifest {
                b1: [0xb1; 32],
                lookup: [0x1c; 32],
                arxd: [0xad; 32],
            },
            release: [0x5e; 32],
        }
    }

    pub(super) fn live_standard(bound: u64) -> LiveProfile {
        let installed = CapabilitySet::from_bits_retain(bound);
        LiveProfile {
            sets: CapabilitySets {
                effective: installed,
                permitted: installed,
                inheritable: CapabilitySet::empty(),
            },
            bounding: bound,
            ambient: 0,
            no_new_privileges: true,
            securebits: 0,
        }
    }

    #[test]
    fn admin_inventory_cannot_enter_a_live_standard_runtime() {
        let live = live_standard(SERVICE_MASK);
        assert_eq!(
            dispatch_checked(Rights::Admin, live, SERVICE_MASK, |_| panic!(
                "runtime entered"
            )),
            ExitCode::Config
        );
        assert_eq!(
            dispatch_checked(Rights::Standard, live, SERVICE_MASK, |rights| {
                assert_eq!(rights, Rights::Standard);
                ExitCode::Clean
            }),
            ExitCode::Clean
        );
    }

    mod eligible;
    pub(super) mod restart;
    mod seccomp;

    #[test]
    fn nonzero_securebits_refuse_both_entries_and_standard_readback() {
        // SECBIT_NO_SETUID_FIXUP disables the normal UID transitions.
        let mut live = live_standard(SERVICE_MASK);
        live.securebits = 1 << 2;
        assert!(standard_capabilities(live, SERVICE_MASK).is_err());
        assert_eq!(
            dispatch_checked(Rights::Standard, live, SERVICE_MASK, |_| panic!(
                "runtime entered"
            )),
            ExitCode::Layout
        );
        live.no_new_privileges = false;
        live.bounding = u64::MAX;
        assert_eq!(
            dispatch_checked(Rights::Admin, live, SERVICE_MASK, |_| panic!(
                "runtime entered"
            )),
            ExitCode::Layout
        );
        live.securebits = 0;
        assert_eq!(
            dispatch_checked(Rights::Admin, live, SERVICE_MASK, |_| ExitCode::Clean),
            ExitCode::Clean
        );
    }

    #[test]
    fn main_preparation_removes_p8_and_rechecks_both_words_before_clone() {
        use std::cell::Cell;

        let observed = Cell::new(live_standard(LAUNCH_BOUND));
        let main = Pid::from_raw(17).unwrap();
        let mut roster = || Ok(vec![main]);
        let mut read = || Ok(observed.get());
        let mut set = |sets| {
            observed.set(LiveProfile {
                sets,
                ..observed.get()
            });
            Ok(())
        };
        prepare_main(main, LAUNCH_BOUND, &mut roster, &mut read, &mut set).unwrap();
        let ordinary = CapabilitySet::from_bits_retain(ORDINARY_MASK);
        assert_eq!(observed.get().sets.effective, ordinary);
        assert_eq!(observed.get().sets.permitted, ordinary);

        observed.set(live_standard(LAUNCH_BOUND));
        // A rejected or lost write cannot release the first worker.
        assert!(prepare_main(main, LAUNCH_BOUND, &mut roster, &mut read, &mut |_| Ok(())).is_err());
    }

    #[test]
    fn surprise_thread_refuses_main_preparation_before_credential_write() {
        let main = Pid::from_raw(17).unwrap();
        let surprise = Pid::from_raw(19).unwrap();
        assert!(
            prepare_main(
                main,
                SERVICE_MASK,
                &mut || Ok(vec![main, surprise]),
                &mut || Ok(live_standard(SERVICE_MASK)),
                &mut |_| panic!("changed credentials with an unexpected thread"),
            )
            .is_err()
        );
    }

    #[test]
    fn handoff_refuses_a_substituted_tid_after_the_first_clone() {
        let main = Pid::from_raw(17).unwrap();
        let first = Pid::from_raw(19).unwrap();
        let foreign = Pid::from_raw(21).unwrap();
        assert_eq!(
            verified_handoff_roster(
                (main, false),
                first,
                || Ok(vec![main, first]),
                |_| Ok(CLOSED_STATUS.into()),
                "",
                SERVICE_MASK,
            )
            .unwrap(),
            [main, first]
        );
        assert!(
            verified_handoff_roster(
                (main, false),
                first,
                || Ok(vec![main, foreign]),
                |_| Ok(CLOSED_STATUS.into()),
                "",
                SERVICE_MASK,
            )
            .is_err()
        );
    }

    /// A roster census over planned roster reads (the last one repeats) and per-thread
    /// status answers; returns the outcome and how many rosters and statuses it read.
    fn census(
        reads: &[Vec<Pid>],
        mut answer: impl FnMut(Pid, usize) -> Result<String>,
    ) -> (Result<()>, usize, usize) {
        let main = Pid::from_raw(17).unwrap();
        let (mut rosters, mut statuses) = (0, 0);
        let outcome = service_roster(
            false,
            main,
            || {
                rosters += 1;
                Ok(reads[(rosters - 1).min(reads.len() - 1)].clone())
            },
            |tid| {
                statuses += 1;
                answer(tid, statuses)
            },
        );
        (outcome, rosters, statuses)
    }

    /// A thread gone before its status opens, and one gone between the open and the read.
    const GONE: [i32; 2] = [libc::ENOENT, libc::ESRCH];

    fn errno(raw: i32) -> anyhow::Error {
        std::io::Error::from_raw_os_error(raw).into()
    }

    #[test]
    fn service_roster_churn_retries_then_checks_one_whole_stable_roster() {
        let (main, a, b) = (
            Pid::from_raw(17).unwrap(),
            Pid::from_raw(19).unwrap(),
            Pid::from_raw(21).unwrap(),
        );
        // Attempt 1 sees a thread appear, attempt 2 sees it exit, attempt 3 is stable.
        let reads = [
            vec![main, a],
            vec![main, a, b],
            vec![main, a, b],
            vec![main, a],
            vec![main, a],
            vec![main, a],
        ];
        let (outcome, rosters, statuses) = census(&reads, |_, _| Ok(CLOSED_STATUS.into()));
        outcome.unwrap();
        assert_eq!(rosters, 6, "three whole attempts");
        // Each attempt reads main once, then every thread of its first roster.
        assert_eq!(statuses, 3 + 4 + 3);
        // The final attempt still checks every thread: a profile fault there refuses.
        let (outcome, ..) = census(&reads, |tid, n| {
            Ok(if n > 7 && tid == a {
                CLOSED_STATUS.replace("Uid:\t0\t0\t0\t0", "Uid:\t1\t1\t1\t1")
            } else {
                CLOSED_STATUS.into()
            })
        });
        assert!(outcome.unwrap_err().downcast_ref::<Churn>().is_none());
    }

    #[test]
    fn a_non_main_thread_that_vanished_retries_and_a_vanished_main_refuses() {
        let (main, a) = (Pid::from_raw(17).unwrap(), Pid::from_raw(19).unwrap());
        let reads = [vec![main, a]];
        for raw in GONE {
            let mut first = true;
            let (outcome, rosters, statuses) = census(&reads, |tid, _| {
                if tid == a && std::mem::take(&mut first) {
                    return Err(errno(raw));
                }
                Ok(CLOSED_STATUS.into())
            });
            outcome.unwrap();
            // Attempt 1 stops at the vanished thread; attempt 2 reads both rosters.
            assert_eq!((rosters, statuses), (1 + 2, 3 + 3));
            // The main thread's status is never churn, before or inside the thread loop.
            for nth in [1, 2] {
                let (outcome, rosters, statuses) = census(&reads, |tid, n| {
                    if tid == main && n == nth {
                        Err(errno(raw))
                    } else {
                        Ok(CLOSED_STATUS.into())
                    }
                });
                assert!(outcome.is_err());
                assert_eq!((rosters, statuses), (1, nth), "no retry");
            }
        }
        // Nor is a non-main procfs error other than a vanished entry.
        let (outcome, rosters, _) = census(&reads, |tid, _| {
            if tid == a {
                Err(errno(libc::EACCES))
            } else {
                Ok(CLOSED_STATUS.into())
            }
        });
        assert!(outcome.is_err());
        assert_eq!(rosters, 1, "no retry");
    }

    #[test]
    fn persistent_churn_fails_closed_after_eight_attempts() {
        let (main, a, b) = (
            Pid::from_raw(17).unwrap(),
            Pid::from_raw(19).unwrap(),
            Pid::from_raw(21).unwrap(),
        );
        let reads: Vec<_> = (0..64)
            .map(|n| {
                if n % 2 == 0 {
                    vec![main, a]
                } else {
                    vec![main, a, b]
                }
            })
            .collect();
        let (outcome, rosters, _) = census(&reads, |_, _| Ok(CLOSED_STATUS.into()));
        assert!(outcome.unwrap_err().downcast_ref::<Churn>().is_some());
        assert_eq!(rosters, 2 * 8);
        // A thread that keeps vanishing also stops at the eighth attempt.
        let (outcome, rosters, _) = census(&[vec![main, a]], |tid, _| {
            if tid == a {
                Err(errno(libc::ENOENT))
            } else {
                Ok(CLOSED_STATUS.into())
            }
        });
        assert!(outcome.is_err());
        assert_eq!(rosters, 8);
    }

    #[test]
    fn a_profile_mismatch_or_roster_refusal_fails_with_zero_retries() {
        let (main, a) = (Pid::from_raw(17).unwrap(), Pid::from_raw(19).unwrap());
        let wrong = [
            CLOSED_STATUS.replace("CapEff:\t0000000000000041", "CapEff:\t0000000000000141"),
            CLOSED_STATUS.replace("Groups:\t\n", "Groups:\t7\n"),
        ];
        for wrong in wrong {
            let (outcome, rosters, statuses) = census(&[vec![main, a]], |tid, _| {
                Ok(if tid == a {
                    wrong.clone()
                } else {
                    CLOSED_STATUS.into()
                })
            });
            assert!(outcome.is_err());
            assert_eq!((rosters, statuses), (1, 3), "no retry");
        }
        // A roster without the main thread, and a failed roster read, never retry.
        let (outcome, rosters, statuses) = census(&[vec![a]], |_, _| Ok(CLOSED_STATUS.into()));
        assert!(outcome.is_err());
        assert_eq!((rosters, statuses), (1, 0));
        // The same holds when the main thread is gone from the closing read only.
        for after in [vec![a], vec![a, Pid::from_raw(21).unwrap()]] {
            let (outcome, rosters, statuses) =
                census(&[vec![main, a], after, vec![main, a]], |_, _| {
                    Ok(CLOSED_STATUS.into())
                });
            assert!(outcome.unwrap_err().downcast_ref::<Churn>().is_none());
            assert_eq!((rosters, statuses), (2, 3), "no retry");
        }
        let mut rosters = 0;
        assert!(
            service_roster(
                false,
                main,
                || {
                    rosters += 1;
                    anyhow::bail!("service task roster procfs")
                },
                |_| Ok(CLOSED_STATUS.into()),
            )
            .is_err()
        );
        assert_eq!(rosters, 1);
        // A roster that only fails its bound on the closing read is not churn either.
        let mut rosters = 0;
        assert!(
            service_roster(
                false,
                main,
                || {
                    rosters += 1;
                    anyhow::ensure!(rosters == 1, "service task roster bound");
                    Ok(vec![main, a])
                },
                |_| Ok(CLOSED_STATUS.into()),
            )
            .is_err()
        );
        assert_eq!(rosters, 2);
    }

    #[test]
    fn the_installed_standard_bound_is_the_ordinary_set_plus_setpcap() {
        assert_eq!(ORDINARY_MASK, 0xc1);
        assert_eq!(SERVICE_MASK, 0x1c1);
        assert_eq!(Kernel::BOUND, 0x1c1);
        assert_eq!(LAUNCH_BOUND, SERVICE_MASK);
    }

    #[test]
    fn stop_cleanup_drops_setpcap_and_reads_it_back_before_any_cleanup() {
        use std::cell::Cell;
        let observed = Cell::new(live_standard(SERVICE_MASK));
        let written = Cell::new(None);
        let read = || Ok(observed.get());
        let set = |sets: CapabilitySets| {
            written.set(Some(sets));
            observed.set(LiveProfile {
                sets,
                ..observed.get()
            });
            Ok(())
        };
        assert_eq!(check_stop(Rights::Standard, read, set), ExitCode::Clean);
        let ordinary = CapabilitySet::from_bits_retain(ORDINARY_MASK);
        let sets = written.get().expect("the post-stop wrote no drop");
        assert_eq!((sets.effective, sets.permitted), (ordinary, ordinary));
        assert!(
            !observed
                .get()
                .sets
                .permitted
                .contains(CapabilitySet::SETPCAP)
        );
        assert!(
            !observed
                .get()
                .sets
                .effective
                .contains(CapabilitySet::SETPCAP)
        );

        // A lost or refused write keeps P8, so the post-stop refuses.
        observed.set(live_standard(SERVICE_MASK));
        assert_eq!(
            check_stop(Rights::Standard, read, |_| Ok(())),
            ExitCode::Layout
        );
        assert_eq!(
            check_stop(Rights::Standard, read, |_| anyhow::bail!("refused")),
            ExitCode::Layout
        );
        // An unreadable profile refuses before any write.
        assert_eq!(
            check_stop(
                Rights::Standard,
                || anyhow::bail!("unreadable"),
                |_| panic!("wrote credentials without a profile")
            ),
            ExitCode::Layout
        );
        // The D2-1 bound and an Admin inventory against a standard task
        // refuse without any write.
        observed.set(live_standard(ORDINARY_MASK));
        assert_eq!(
            check_stop(Rights::Standard, read, |_| panic!("wrote credentials")),
            ExitCode::Layout
        );
        observed.set(live_standard(SERVICE_MASK));
        assert_eq!(
            check_stop(Rights::Admin, read, |_| panic!("wrote credentials")),
            ExitCode::Config
        );
        // An Admin post-stop holds no standard bound and writes nothing.
        let mut admin = live_standard((1 << 41) - 1);
        admin.no_new_privileges = false;
        assert_eq!(
            check_stop(Rights::Admin, || Ok(admin), |_| panic!("wrote credentials")),
            ExitCode::Clean
        );
    }

    #[test]
    fn closed_service_refuses_permitted_setpcap_and_other_bounds() {
        let status = CLOSED_STATUS;
        assert!(supervisor_status(status));
        for wrong in [
            status.replace("CapPrm:\t00000000000000c1", "CapPrm:\t00000000000001c1"),
            status.replace("CapEff:\t0000000000000041", "CapEff:\t0000000000000141"),
            // The D2-1 bound, a lowered one and widened ones are all wrong.
            status.replace("CapBnd:\t00000000000001c1", "CapBnd:\t00000000000000c1"),
            status.replace("CapBnd:\t00000000000001c1", "CapBnd:\t00000000000001c0"),
            status.replace("CapBnd:\t00000000000001c1", "CapBnd:\t00000000000003c1"),
            status.replace("CapBnd:\t00000000000001c1", "CapBnd:\t00000001000001c1"),
            format!("{status}CapAmb:\t0000000000000000\n"),
        ] {
            assert!(!supervisor_status(&wrong));
        }
    }
}
