//! The per-task exec monitor of ADR 0101 (M1 continuity).
//!
//! A verified final entry arms a software dummy perf event on its own thread
//! before it reads input or forks. The event never inherits and carries
//! `remove_on_exec`, so the kernel removes it when that thread's process
//! executes a new image, and ends it when the thread dies. Either way the
//! event's state becomes `EXIT` and `poll` reports `POLLHUP`. The verifier
//! pins the original event received on the authenticated channel and checks
//! it before every use. Any hangup, error, invalid descriptor, poll failure or
//! lost custody invalidates the generation permanently. The event covers only
//! exec after arming; it says nothing about what ran before.
//!
//! The kernel reports `POLLHUP` for a perf event without a ring buffer even
//! while it is live, so every holder maps the event's single control page
//! (zero data pages, read only, never dereferenced). The mapping keeps the
//! buffer attached for as long as that holder owns the monitor.
//!
//! Dormant through D2-2: nothing in the service arms or checks a monitor
//! yet; the M1 launch controller does (PR C).

use std::{
    fmt,
    mem::{align_of, offset_of, size_of},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

#[cfg(test)]
mod tests;

/// Linux UAPI `PERF_TYPE_SOFTWARE`.
const PERF_TYPE_SOFTWARE: u32 = 1;
/// Linux UAPI `PERF_COUNT_SW_DUMMY`: counts nothing and needs no PMU counter.
const PERF_COUNT_SW_DUMMY: u64 = 9;
/// Linux UAPI `PERF_ATTR_SIZE_VER5`, the first size that ends at
/// `__reserved_2`. Any kernel that knows `remove_on_exec` accepts it.
const PERF_ATTR_SIZE_VER5: u32 = 112;
/// Linux UAPI `PERF_FLAG_FD_CLOEXEC` (`1UL << 3`).
const PERF_FLAG_FD_CLOEXEC: u64 = 1 << 3;

// Bit positions in the `__u64 disabled : 1, ...` word of
// `include/uapi/linux/perf_event.h`, first-declared field in bit 0.
const ATTR_DISABLED: u64 = 1 << 0;
const ATTR_INHERIT: u64 = 1 << 1;
const ATTR_EXCLUDE_KERNEL: u64 = 1 << 5;
const ATTR_EXCLUDE_HV: u64 = 1 << 6;
const ATTR_ENABLE_ON_EXEC: u64 = 1 << 12;
const ATTR_INHERIT_THREAD: u64 = 1 << 35;
const ATTR_REMOVE_ON_EXEC: u64 = 1 << 36;
const ATTR_SIGTRAP: u64 = 1 << 37;
/// Enabled from creation, never inherited, user-only, removed on exec.
const MONITOR_FLAGS: u64 = ATTR_EXCLUDE_KERNEL | ATTR_EXCLUDE_HV | ATTR_REMOVE_ON_EXEC;
/// Bits that would start the event disabled, let a child or thread inherit
/// it, enable it on exec instead of removing it, or signal the task.
const FORBIDDEN_FLAGS: u64 =
    ATTR_DISABLED | ATTR_INHERIT | ATTR_ENABLE_ON_EXEC | ATTR_INHERIT_THREAD | ATTR_SIGTRAP;
const _: () = assert!(MONITOR_FLAGS & FORBIDDEN_FLAGS == 0);

// Linux generic errno values (x86-64 and every other `asm-generic` ABI).
const LINUX_EPERM: i32 = 1;
const LINUX_EACCES: i32 = 13;
const LINUX_EINVAL: i32 = 22;
const LINUX_ENOSYS: i32 = 38;
const LINUX_EOPNOTSUPP: i32 = 95;

// Linux `poll` event bits.
const LINUX_POLLIN: u16 = 0x0001;
const LINUX_POLLERR: u16 = 0x0008;
const LINUX_POLLHUP: u16 = 0x0010;
const LINUX_POLLNVAL: u16 = 0x0020;

/// Linux UAPI `struct perf_event_attr` up to `PERF_ATTR_SIZE_VER5`.
///
/// Unions are represented by their first 64- or 32-bit member and the
/// bitfield word by `flags`; `to_le_bytes` restates the exact wire image.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PerfEventAttr {
    type_: u32,
    size: u32,
    config: u64,
    /// `sample_period` / `sample_freq`.
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    /// The `disabled : 1, inherit : 1, ...` bitfield word.
    flags: u64,
    /// `wakeup_events` / `wakeup_watermark`.
    wakeup_events: u32,
    bp_type: u32,
    /// `bp_addr` / `kprobe_func` / `uprobe_path` / `config1`.
    config1: u64,
    /// `bp_len` / `kprobe_addr` / `probe_offset` / `config2`.
    config2: u64,
    branch_sample_type: u64,
    sample_regs_user: u64,
    sample_stack_user: u32,
    clockid: i32,
    sample_regs_intr: u64,
    aux_watermark: u32,
    sample_max_stack: u16,
    reserved_2: u16,
}

const _: () = {
    assert!(size_of::<PerfEventAttr>() == PERF_ATTR_SIZE_VER5 as usize);
    assert!(align_of::<PerfEventAttr>() == 8);
    assert!(offset_of!(PerfEventAttr, type_) == 0);
    assert!(offset_of!(PerfEventAttr, size) == 4);
    assert!(offset_of!(PerfEventAttr, config) == 8);
    assert!(offset_of!(PerfEventAttr, sample_period) == 16);
    assert!(offset_of!(PerfEventAttr, sample_type) == 24);
    assert!(offset_of!(PerfEventAttr, read_format) == 32);
    assert!(offset_of!(PerfEventAttr, flags) == 40);
    assert!(offset_of!(PerfEventAttr, wakeup_events) == 48);
    assert!(offset_of!(PerfEventAttr, bp_type) == 52);
    assert!(offset_of!(PerfEventAttr, config1) == 56);
    assert!(offset_of!(PerfEventAttr, config2) == 64);
    assert!(offset_of!(PerfEventAttr, branch_sample_type) == 72);
    assert!(offset_of!(PerfEventAttr, sample_regs_user) == 80);
    assert!(offset_of!(PerfEventAttr, sample_stack_user) == 88);
    assert!(offset_of!(PerfEventAttr, clockid) == 92);
    assert!(offset_of!(PerfEventAttr, sample_regs_intr) == 96);
    assert!(offset_of!(PerfEventAttr, aux_watermark) == 104);
    assert!(offset_of!(PerfEventAttr, sample_max_stack) == 108);
    assert!(offset_of!(PerfEventAttr, reserved_2) == 110);
};

impl PerfEventAttr {
    /// The only attribute this module ever passes to the kernel.
    const fn remove_on_exec_dummy() -> Self {
        Self {
            type_: PERF_TYPE_SOFTWARE,
            size: PERF_ATTR_SIZE_VER5,
            config: PERF_COUNT_SW_DUMMY,
            sample_period: 0,
            sample_type: 0,
            read_format: 0,
            flags: MONITOR_FLAGS,
            wakeup_events: 0,
            bp_type: 0,
            config1: 0,
            config2: 0,
            branch_sample_type: 0,
            sample_regs_user: 0,
            sample_stack_user: 0,
            clockid: 0,
            sample_regs_intr: 0,
            aux_watermark: 0,
            sample_max_stack: 0,
            reserved_2: 0,
        }
    }

    /// The little-endian image the kernel reads on x86-64.
    #[cfg(test)]
    fn to_le_bytes(self) -> [u8; PERF_ATTR_SIZE_VER5 as usize] {
        let mut bytes = [0; PERF_ATTR_SIZE_VER5 as usize];
        let mut put = |offset: usize, field: &[u8]| {
            bytes[offset..offset + field.len()].copy_from_slice(field);
        };
        put(0, &self.type_.to_le_bytes());
        put(4, &self.size.to_le_bytes());
        put(8, &self.config.to_le_bytes());
        put(16, &self.sample_period.to_le_bytes());
        put(24, &self.sample_type.to_le_bytes());
        put(32, &self.read_format.to_le_bytes());
        put(40, &self.flags.to_le_bytes());
        put(48, &self.wakeup_events.to_le_bytes());
        put(52, &self.bp_type.to_le_bytes());
        put(56, &self.config1.to_le_bytes());
        put(64, &self.config2.to_le_bytes());
        put(72, &self.branch_sample_type.to_le_bytes());
        put(80, &self.sample_regs_user.to_le_bytes());
        put(88, &self.sample_stack_user.to_le_bytes());
        put(92, &self.clockid.to_le_bytes());
        put(96, &self.sample_regs_intr.to_le_bytes());
        put(104, &self.aux_watermark.to_le_bytes());
        put(108, &self.sample_max_stack.to_le_bytes());
        put(110, &self.reserved_2.to_le_bytes());
        bytes
    }
}

/// Why a monitor or its generation can no longer be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidationReason {
    /// `POLLHUP`: the event was removed by exec or its task exited.
    Hangup,
    /// `POLLERR`.
    Error,
    /// `POLLNVAL`: the descriptor is not open.
    InvalidFd,
    /// Bits other than `POLLIN` with none of the three above.
    UnexpectedEvents(u16),
    /// `poll` itself failed with this errno.
    PollFailed(i32),
    /// The holder lost custody of the original event.
    LostCustody,
    /// The event could not be armed, so the generation never opened.
    ArmingRefused,
}

impl fmt::Display for InvalidationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hangup => f.write_str("exec monitor hung up (exec or task exit)"),
            Self::Error => f.write_str("exec monitor reported an error"),
            Self::InvalidFd => f.write_str("exec monitor descriptor is invalid"),
            Self::UnexpectedEvents(bits) => {
                write!(
                    f,
                    "exec monitor reported unexpected poll events {bits:#06x}"
                )
            }
            Self::PollFailed(errno) => write!(f, "exec monitor poll failed with errno {errno}"),
            Self::LostCustody => f.write_str("exec monitor custody was lost"),
            Self::ArmingRefused => f.write_str("exec monitor could not be armed"),
        }
    }
}

impl std::error::Error for InvalidationReason {}

/// One observation of a monitor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonitorState {
    Live,
    Invalidated(InvalidationReason),
}

/// Classifies the `revents` of one non-blocking `poll` on the event.
///
/// Only an empty set or a lone `POLLIN` is live.
const fn classify_revents(revents: u16) -> MonitorState {
    if revents & LINUX_POLLNVAL != 0 {
        MonitorState::Invalidated(InvalidationReason::InvalidFd)
    } else if revents & LINUX_POLLERR != 0 {
        MonitorState::Invalidated(InvalidationReason::Error)
    } else if revents & LINUX_POLLHUP != 0 {
        MonitorState::Invalidated(InvalidationReason::Hangup)
    } else if revents & !LINUX_POLLIN != 0 {
        MonitorState::Invalidated(InvalidationReason::UnexpectedEvents(revents))
    } else {
        MonitorState::Live
    }
}

/// Why arming or accepting a monitor failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecMonitorError {
    /// `EPERM` or `EACCES`: `perf_event_paranoid`, an LSM or seccomp.
    Denied(i32),
    /// `ENOSYS`, `EOPNOTSUPP` or `EINVAL`: the kernel lacks the event or flag.
    Unsupported(i32),
    /// Any other `perf_event_open` or descriptor errno.
    Os(i32),
    /// Mapping the control page failed with this errno.
    Map(i32),
    /// A received descriptor is not a perf event.
    NotPerfEvent,
    /// The event was already invalidated when it was armed or received.
    NotLive(InvalidationReason),
}

impl fmt::Display for ExecMonitorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Denied(errno) => write!(f, "perf_event_open denied with errno {errno}"),
            Self::Unsupported(errno) => {
                write!(f, "perf_event_open unsupported with errno {errno}")
            }
            Self::Os(errno) => write!(f, "exec monitor failed with errno {errno}"),
            Self::Map(errno) => {
                write!(f, "exec monitor control page map failed with errno {errno}")
            }
            Self::NotPerfEvent => f.write_str("received descriptor is not a perf event"),
            Self::NotLive(reason) => write!(f, "exec monitor is not live: {reason}"),
        }
    }
}

impl std::error::Error for ExecMonitorError {}

/// Classifies a `perf_event_open` errno. Nothing here is ever a success.
const fn classify_open_errno(errno: i32) -> ExecMonitorError {
    match errno {
        LINUX_EPERM | LINUX_EACCES => ExecMonitorError::Denied(errno),
        LINUX_ENOSYS | LINUX_EOPNOTSUPP | LINUX_EINVAL => ExecMonitorError::Unsupported(errno),
        _ => ExecMonitorError::Os(errno),
    }
}

/// A source of monitor observations.
pub trait MonitorBackend {
    /// One non-blocking observation. Implementations never block.
    fn poll_state(&self) -> MonitorState;
}

/// A generation that may be used only while its monitor stays live.
///
/// The latch is monotonic: once any observation or custody loss invalidates
/// the generation, no later `Live` observation reopens it.
#[derive(Debug)]
pub struct GenerationMonitor<B> {
    backend: Option<B>,
    invalidated: AtomicBool,
    reason: OnceLock<InvalidationReason>,
}

impl<B: MonitorBackend> GenerationMonitor<B> {
    /// Opens a generation over an armed or received monitor.
    pub fn new(backend: B) -> Self {
        Self {
            backend: Some(backend),
            invalidated: AtomicBool::new(false),
            reason: OnceLock::new(),
        }
    }

    /// Opens a generation only if arming succeeded. A refused arming yields
    /// a generation that is closed from the start and never opens.
    pub fn from_arming<E>(armed: Result<B, E>) -> Self {
        if let Ok(backend) = armed {
            Self::new(backend)
        } else {
            let closed = Self {
                backend: None,
                invalidated: AtomicBool::new(false),
                reason: OnceLock::new(),
            };
            closed.invalidate(InvalidationReason::ArmingRefused);
            closed
        }
    }

    /// Checks the monitor immediately before a use of the generation.
    ///
    /// # Errors
    ///
    /// Returns the first recorded reason once the generation is invalidated,
    /// whether by this observation, an earlier one or lost custody.
    pub fn verify_before_use(&self) -> Result<(), InvalidationReason> {
        if let Some(reason) = self.recorded() {
            return Err(reason);
        }
        let state = match &self.backend {
            Some(backend) => backend.poll_state(),
            None => MonitorState::Invalidated(InvalidationReason::ArmingRefused),
        };
        if let MonitorState::Invalidated(reason) = state {
            self.invalidate(reason);
        }
        // A custody loss recorded while the backend was observed also wins.
        self.recorded().map_or(Ok(()), Err)
    }

    /// Records that the holder lost custody of the original event.
    pub fn invalidate_custody(&self) {
        self.invalidate(InvalidationReason::LostCustody);
    }

    /// Whether the generation is permanently invalidated.
    pub fn is_invalidated(&self) -> bool {
        self.invalidated.load(Ordering::Acquire)
    }

    fn invalidate(&self, reason: InvalidationReason) {
        // The first reason wins; the latch is published after it.
        self.reason.get_or_init(|| reason);
        self.invalidated.store(true, Ordering::Release);
    }

    fn recorded(&self) -> Option<InvalidationReason> {
        if self.invalidated.load(Ordering::Acquire) {
            Some(
                self.reason
                    .get()
                    .copied()
                    .unwrap_or(InvalidationReason::LostCustody),
            )
        } else {
            None
        }
    }
}

/// How a check right after a completed event differed from an immediate,
/// permanent invalidation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImmediateCheckFailure {
    /// The generation was already invalidated before the first check, so
    /// that check could not observe the event.
    AlreadyInvalidated(InvalidationReason),
    /// The first check after the event returned this instead.
    FirstCheck(Result<(), InvalidationReason>),
    /// A repeated check returned this instead.
    NotPermanent(Result<(), InvalidationReason>),
}

/// Checks, without any retry, that the very first `verify_before_use` after
/// a completed event already reports `expected`, then that three repeated
/// checks keep it.
///
/// Call it only after the event is known to be complete, such as the new
/// image acknowledging that exec finished or the task being reaped. A
/// backend that is still `Live` on that first check fails, even if it would
/// invalidate on a later one.
///
/// # Errors
///
/// The first observation that differed.
pub fn check_invalidated_immediately<B: MonitorBackend>(
    generation: &GenerationMonitor<B>,
    expected: InvalidationReason,
) -> Result<(), ImmediateCheckFailure> {
    if let Some(reason) = generation.recorded() {
        return Err(ImmediateCheckFailure::AlreadyInvalidated(reason));
    }
    let first = generation.verify_before_use();
    if first != Err(expected) {
        return Err(ImmediateCheckFailure::FirstCheck(first));
    }
    for _ in 0..3 {
        let repeated = generation.verify_before_use();
        if repeated != Err(expected) || !generation.is_invalidated() {
            return Err(ImmediateCheckFailure::NotPermanent(repeated));
        }
    }
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub use linux::ExecMonitor;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod linux {
    use super::{
        ExecMonitorError, InvalidationReason, MonitorBackend, MonitorState, PERF_FLAG_FD_CLOEXEC,
        PerfEventAttr, classify_open_errno, classify_revents,
    };
    use rustix::{
        event::{PollFd, PollFlags, Timespec, poll},
        mm::{MapFlags, ProtFlags, mmap, munmap},
    };
    use std::{
        ffi::c_void,
        fs, io,
        os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
        ptr,
    };

    const _: () = {
        assert!(super::LINUX_EPERM == libc::EPERM);
        assert!(super::LINUX_EACCES == libc::EACCES);
        assert!(super::LINUX_EINVAL == libc::EINVAL);
        assert!(super::LINUX_ENOSYS == libc::ENOSYS);
        assert!(super::LINUX_EOPNOTSUPP == libc::EOPNOTSUPP);
        assert!(super::LINUX_POLLIN == PollFlags::IN.bits());
        assert!(super::LINUX_POLLERR == PollFlags::ERR.bits());
        assert!(super::LINUX_POLLHUP == PollFlags::HUP.bits());
        assert!(super::LINUX_POLLNVAL == PollFlags::NVAL.bits());
    };

    /// The `readlink` target of every perf event descriptor.
    const PERF_EVENT_LINK: &str = "anon_inode:[perf_event]";

    /// The event's control page, mapped so the event keeps a ring buffer.
    #[derive(Debug)]
    struct ControlPage {
        /// Only ever handed back to `munmap`; never dereferenced.
        addr: usize,
        len: usize,
    }

    impl ControlPage {
        fn map(fd: BorrowedFd<'_>) -> Result<Self, ExecMonitorError> {
            let len = rustix::param::page_size();
            if len == 0 {
                return Err(ExecMonitorError::Map(libc::EINVAL));
            }
            // SAFETY: `len` is nonzero and the null hint lets the kernel choose a fresh address,
            // so no existing mapping is replaced. A shared read-only map of
            // one page at offset 0 of a perf event is its user control page
            // with zero data pages. This process never reads or writes it
            // and unmaps it exactly once, in `Drop`.
            let addr = unsafe {
                mmap(
                    ptr::null_mut(),
                    len,
                    ProtFlags::READ,
                    MapFlags::SHARED,
                    fd,
                    0,
                )
            }
            .map_err(|error| ExecMonitorError::Map(error.raw_os_error()))?;
            Ok(Self {
                addr: addr.expose_provenance(),
                len,
            })
        }
    }

    impl Drop for ControlPage {
        fn drop(&mut self) {
            let addr = ptr::with_exposed_provenance_mut::<c_void>(self.addr);
            // SAFETY: `addr` and `len` describe the mapping created in `map`,
            // no reference into it exists, and it is unmapped only here.
            let _ = unsafe { munmap(addr, self.len) };
        }
    }

    /// One armed or received per-task `remove_on_exec` perf event.
    #[derive(Debug)]
    pub struct ExecMonitor {
        page: ControlPage,
        fd: OwnedFd,
    }

    impl ExecMonitor {
        /// Arms a monitor on the calling thread.
        ///
        /// Call it in the verified final entry before it reads input or
        /// forks. The event is enabled at creation and covers only later exec.
        ///
        /// # Errors
        ///
        /// `Denied` when perf is refused, `Unsupported` when the kernel lacks
        /// the event or `remove_on_exec`, otherwise `Os`, `Map` or `NotLive`.
        pub fn arm_current_thread() -> Result<Self, ExecMonitorError> {
            let mut attr = PerfEventAttr::remove_on_exec_dummy();
            // SAFETY: the kernel reads exactly `attr.size` bytes from the
            // live, exclusively borrowed C-layout `attr` (its size and offsets
            // are asserted at compile time). Its only possible write is the
            // `u32` size field on E2BIG, which stays inside `attr`. The other
            // arguments are integers: the calling thread, any CPU, no group
            // and close-on-exec.
            let raw = unsafe {
                libc::syscall(
                    libc::SYS_perf_event_open,
                    ptr::addr_of_mut!(attr),
                    libc::c_long::from(0_i32),
                    libc::c_long::from(-1_i32),
                    libc::c_long::from(-1_i32),
                    PERF_FLAG_FD_CLOEXEC,
                )
            };
            if raw < 0 {
                let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                return Err(classify_open_errno(errno));
            }
            let raw = RawFd::try_from(raw).map_err(|_| ExecMonitorError::Os(libc::EOVERFLOW))?;
            // SAFETY: perf_event_open just returned this new descriptor and
            // nothing else owns it.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            Self::accept(fd)
        }

        /// Accepts the original event received on an authenticated channel.
        ///
        /// # Errors
        ///
        /// `NotPerfEvent` for any other descriptor, `Map` when the control
        /// page cannot be mapped and `NotLive` when it already hung up.
        pub fn from_received_fd(fd: OwnedFd) -> Result<Self, ExecMonitorError> {
            let link = fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
                .map_err(|error| ExecMonitorError::Os(error.raw_os_error().unwrap_or(0)))?;
            if link.as_os_str() != PERF_EVENT_LINK {
                return Err(ExecMonitorError::NotPerfEvent);
            }
            Self::accept(fd)
        }

        fn accept(fd: OwnedFd) -> Result<Self, ExecMonitorError> {
            let page = ControlPage::map(fd.as_fd())?;
            let monitor = Self { page, fd };
            match monitor.poll_state() {
                MonitorState::Live => Ok(monitor),
                MonitorState::Invalidated(reason) => Err(ExecMonitorError::NotLive(reason)),
            }
        }

        /// One non-blocking observation of the event.
        #[must_use]
        pub fn poll_state(&self) -> MonitorState {
            let mut fds = [PollFd::new(&self.fd, PollFlags::IN)];
            match poll(&mut fds, Some(&Timespec::default())) {
                Ok(_) => classify_revents(fds[0].revents().bits()),
                Err(error) => {
                    MonitorState::Invalidated(InvalidationReason::PollFailed(error.raw_os_error()))
                }
            }
        }

        /// A duplicate of the event descriptor, for the authenticated channel.
        ///
        /// # Errors
        ///
        /// Returns the `fcntl(F_DUPFD_CLOEXEC)` error.
        pub fn try_clone_fd(&self) -> io::Result<OwnedFd> {
            self.fd.try_clone()
        }

        /// The event descriptor without its control page mapping.
        #[must_use]
        pub fn into_fd(self) -> OwnedFd {
            let Self { page, fd } = self;
            drop(page);
            fd
        }
    }

    impl AsFd for ExecMonitor {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.fd.as_fd()
        }
    }

    impl MonitorBackend for ExecMonitor {
        fn poll_state(&self) -> MonitorState {
            ExecMonitor::poll_state(self)
        }
    }
}
