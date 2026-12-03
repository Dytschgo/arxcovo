//! Bounded, ordered guarded stdin channel and dual-clock cutoff enforcement
//! for held QEMU fixture launches.
//!
//! A held QEMU stdin channel can transition once from startup mode into
//! guarded mode via a worker-acknowledged command that atomically closes
//! unguarded writes and accounts for earlier writes. After guarded entry, every
//! subsequent QMP command on that channel (including #523 and #525 commands)
//! must go through `GuardedStdin`.
//!
//! In guarded mode, each queued complete frame carries its absolute
//! `TrialCutoff` (both Tokio monotonic time and boot uptime where available),
//! and the stdin worker checks boot uptime, caller liveness, poison,
//! cancellation, and monotonic time (last among the clock checks); when a
//! synchronous route verifier is attached, it runs next and is followed
//! immediately by a bounded in-process recheck of the same guard set (with
//! monotonic time last) before each OS write (including `Interrupted` retries)
//! and in the same order after the write before acknowledging completion. Any
//! short write immediately poisons the channel with no continuation write.
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "generic guarded stdin API consumed by open-minimal fixture QMP callers (#523, #525)"
    )
)]

use crate::service::Shutdown;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};

/// Cancellation sampled at the final pipe-write boundary.
pub(crate) trait PipeCancellation {
    fn is_cancelled(&self) -> bool;
}

impl PipeCancellation for Shutdown {
    fn is_cancelled(&self) -> bool {
        Shutdown::is_cancelled(self)
    }
}

/// Maximum queued guarded commands on one held fixture stdin channel.
pub(crate) const GUARDED_QUEUE_CAPACITY: usize = 16;

/// Maximum serialized byte length of a single guarded QMP command frame.
/// Bounded to match the stdio bridge capacity while accommodating fixture
/// control commands such as `x-arx-drift-arm` and shutdown commands.
pub(crate) const MAX_GUARDED_FRAME_BYTES: usize = 8192;

/// Dual-clock source shared across QMP callers, the guarded stdin worker, and
/// native custody checks.
pub(crate) trait ClockSource: Send + Sync {
    /// Current Tokio monotonic instant (used for wake bounds and monotonic cutoffs).
    fn tokio_now(&self) -> Instant;

    /// Current boot-uptime clock in milliseconds (`GetTickCount64` on Windows).
    fn uptime_ms(&self) -> u64;
}

/// Absolute cutoff carried intact through QMP, the guarded stdin worker, and
/// native custody checks.
///
/// `deadline` is always enforced (and serves as the async wake bound); when
/// `uptime_ms` is present, the boot-uptime clock is enforced directly alongside
/// it. Equality on either clock means closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TrialCutoff {
    deadline: Instant,
    uptime_ms: Option<u64>,
}

impl TrialCutoff {
    /// Captures a dual-clock cutoff carrying both monotonic and boot-uptime bounds.
    pub(crate) fn capture(deadline: Instant, uptime_ms: u64) -> Self {
        Self {
            deadline,
            uptime_ms: Some(uptime_ms),
        }
    }

    /// Captures a monotonic-only cutoff for callers without a boot-uptime bound.
    pub(crate) fn monotonic(deadline: Instant) -> Self {
        Self {
            deadline,
            uptime_ms: None,
        }
    }

    /// Projects a dual-clock `TrialCutoff` by sampling Tokio time before boot
    /// uptime so a scheduling gap between the two reads can only make the wake
    /// bound earlier, never later.
    pub(crate) fn project(
        tokio_now: impl FnOnce() -> Instant,
        uptime_now: impl FnOnce() -> u64,
        cutoff_uptime_ms: u64,
    ) -> Self {
        let now = tokio_now();
        let remaining = cutoff_uptime_ms.saturating_sub(uptime_now());
        Self {
            deadline: now + Duration::from_millis(remaining),
            uptime_ms: Some(cutoff_uptime_ms),
        }
    }

    pub(crate) fn deadline(self) -> Instant {
        self.deadline
    }

    pub(crate) fn uptime_ms(self) -> Option<u64> {
        self.uptime_ms
    }

    /// Open only while every carried clock is strictly before the cutoff.
    pub(crate) fn open(self, now: Instant, uptime_ms: u64) -> bool {
        now < self.deadline && self.uptime_ms.is_none_or(|cutoff| uptime_ms < cutoff)
    }

    /// Checks every carried clock directly via `clocks`, sampling the monotonic
    /// clock LAST immediately before returning so the final read reflects time
    /// as of the write. Equality on any carried clock means closed.
    pub(crate) fn is_open(self, clocks: &dyn ClockSource) -> bool {
        if let Some(cutoff) = self.uptime_ms
            && clocks.uptime_ms() >= cutoff
        {
            return false;
        }
        clocks.tokio_now() < self.deadline
    }

    /// Restricts this cutoff by another bound (such as a shorter release
    /// budget). Can only tighten either clock, never extend it or drop an
    /// existing boot-uptime bound.
    pub(crate) fn restrict(self, other: Self) -> Self {
        let uptime_ms = match (self.uptime_ms, other.uptime_ms) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        Self {
            deadline: self.deadline.min(other.deadline),
            uptime_ms,
        }
    }

    /// Restricts only the monotonic deadline, never extending it.
    pub(crate) fn restrict_deadline(self, bound: Instant) -> Self {
        Self {
            deadline: self.deadline.min(bound),
            uptime_ms: self.uptime_ms,
        }
    }
}

/// Refusal reported by the guarded stdin worker for a mode transition or
/// guarded frame write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GuardedWriteError {
    /// Cutoff closed before any OS pipe write occurred (zero bytes written).
    Expired,
    /// Cancellation or abandoned caller before any OS pipe write (zero bytes written).
    Cancelled,
    /// Partial write, interrupted write crossing cutoff, late write completion,
    /// I/O error, or unaccounted pre-guarded state permanently poisoned the channel.
    Poisoned,
}

/// Synchronous custody check run on the pipe worker before dispatch.
pub(crate) type WriteVerifier = dyn Fn() -> bool + Send;

/// Ordered commands accepted by the guarded stdin worker.
pub(crate) enum GuardedStdinCmd {
    /// Accounts for any earlier unguarded writes and permanently disables
    /// unguarded writes on the held stdin pipe.
    EnterGuarded {
        ack: oneshot::Sender<Result<(), GuardedWriteError>>,
    },
    /// Writes one complete, bounded frame while every carried clock remains
    /// open, acknowledging completion only after rechecking every clock.
    WriteGuarded {
        frame: Vec<u8>,
        cutoff: TrialCutoff,
        verifier: Option<Box<WriteVerifier>>,
        ack: oneshot::Sender<Result<(), GuardedWriteError>>,
    },
}

/// Outcome of a single guarded OS pipe write attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GuardedWriteOutcome {
    /// Complete frame written and re-verified before cutoff on every clock.
    Written,
    /// Zero OS write calls occurred because a carried clock reached the cutoff.
    ExpiredBeforeWrite,
    /// Zero OS write calls occurred because of cancellation or dropped caller.
    CancelledBeforeWrite,
    /// Partial write, interrupted retry after expiry/cancel, late completion,
    /// or I/O error. The worker must poison the channel and stop writing.
    Poisoned,
}

#[cfg(test)]
pub(crate) fn write_guarded_pipe(
    pipe: &mut impl std::io::Write,
    bytes: &[u8],
    cutoff: TrialCutoff,
    clocks: &dyn ClockSource,
    poisoned: &AtomicBool,
    cancel: &impl PipeCancellation,
    caller_closed: impl Fn() -> bool,
) -> GuardedWriteOutcome {
    write_guarded_pipe_verified(
        pipe,
        (bytes, None),
        cutoff,
        clocks,
        poisoned,
        cancel,
        caller_closed,
    )
}

/// Writes one complete, bounded frame directly to `pipe`, enforcing this exact
/// pre-write sequence before EACH OS write (including `Interrupted` retries):
/// 1. Full guard set: boot uptime (when carried), caller liveness
///    (`caller_closed`), shared poison flag, cancellation
///    (`cancel.is_cancelled()`), and monotonic clock (`clocks.tokio_now()`,
///    last among the clock checks).
/// 2. Optional synchronous route verifier (`verifier`, e.g. non-blocking
///    `GetBestRoute2` for fixture `cont`).
/// 3. When `verifier` is present, a second non-blocking pass of the full guard
///    set (uptime, liveness, poison, cancellation, and monotonic clock last),
///    so any cutoff expiry, cancellation, caller drop, or poison that closes
///    during the route lookup returns `Poisoned` with zero OS write attempts
///    (and zero additional OS write attempts on `Interrupted` retry) and zero
///    bytes written.
/// 4. `pipe.write(bytes)`.
///
/// The post-write check mirrors the pre-write sequence before acknowledging
/// completion: full guard set, then optional `verifier`, then the full guard
/// set again (with monotonic last), returning `Poisoned` if any check fails.
/// Any short write (`written != bytes.len()`) immediately poisons the channel
/// with no continuation write.
///
/// Residual window: between the route sample (`verifier`) and kernel
/// `WriteFile`, only the bounded in-process guard recheck (clock reads, atomic
/// loads, caller-closed check, and watch state read — no allocation or I/O)
/// and any OS thread deschedule can intervene. An expiry or route drift inside
/// that residual window can submit at most this single already-validated frame,
/// and remains fail-safe on both sides:
/// - Host side: the post-write recheck (both clocks, liveness, poison,
///   cancellation, and `verifier`) returns `Poisoned`, refusing retries,
///   `system_powerdown`, and any subsequent command and forcing checked Job
///   termination (`DirtyRelease` / `TeardownUncertain` with charge retained).
/// - Backend side (ADR 0087, #523): in `tools/qemu/arxcovo-public-egress-v2.patch`,
///   `arm_monitors` registers `NotifyRouteChange2`,
///   `NotifyUnicastIpAddressChange`, and `NotifyIpInterfaceChange`, whose
///   callbacks (`route_changed`, `address_changed`, `interface_changed`)
///   unconditionally latch `policy->faulted = true`, causing `arx_poll` to
///   quiesce all guest flows and call `net_slirp_arx_fault` ->
///   `qemu_system_vmstop_request(RUN_STATE_PAUSED)`. In
///   `tools/qemu/arxcovo-refusal-trace.patch` (around line 1430),
///   shutdown-only resume runs only after `arx_fault_quiesced(slirp)` is
///   already true and the host has already saved its closed evidence;
///   `policy->faulted` stays latched across resume so `arx_allows`,
///   `arx_check_peer`, and `arx_bind` refuse every subsequent guest packet
///   with zero host socket operations. Later denials append refusal records to
///   the backend trace while preserving the previously captured prefix
///   unchanged, leaving the host's saved evidence unaffected. QEMU-side cutoff
///   enforcement is noted as possible future hardening.
pub(crate) fn write_guarded_pipe_verified(
    pipe: &mut impl std::io::Write,
    frame: (&[u8], Option<&WriteVerifier>),
    cutoff: TrialCutoff,
    clocks: &dyn ClockSource,
    poisoned: &AtomicBool,
    cancel: &impl PipeCancellation,
    caller_closed: impl Fn() -> bool,
) -> GuardedWriteOutcome {
    let (bytes, verifier) = frame;
    if bytes.is_empty() || bytes.len() > MAX_GUARDED_FRAME_BYTES {
        return GuardedWriteOutcome::Poisoned;
    }
    let mut attempted_os_write = false;
    let guards_closed = || {
        cutoff
            .uptime_ms()
            .is_some_and(|uptime_cutoff| clocks.uptime_ms() >= uptime_cutoff)
            || caller_closed()
            || poisoned.load(Ordering::Acquire)
            // `WorkerShutdown::is_cancelled` acquires a bounded, runtime-internal
            // watch read lock (writers hold it only for a `send`); keeping the
            // monotonic deadline check immediately after covers any lock wait.
            || cancel.is_cancelled()
            || clocks.tokio_now() >= cutoff.deadline()
    };
    loop {
        // 1. Sample boot uptime first (when carried) so any caller drop,
        //    poison, or cancellation occurring during `uptime_ms()` is caught
        //    before `pipe.write(bytes)`.
        if let Some(uptime_cutoff) = cutoff.uptime_ms()
            && clocks.uptime_ms() >= uptime_cutoff
        {
            return if attempted_os_write {
                GuardedWriteOutcome::Poisoned
            } else {
                GuardedWriteOutcome::ExpiredBeforeWrite
            };
        }
        // 2. Check caller liveness, poison, and cancellation, then sample the
        //    monotonic cutoff LAST among the clock checks (and immediately
        //    before `pipe.write(bytes)` when no route verifier is attached).
        if caller_closed() {
            return if attempted_os_write {
                GuardedWriteOutcome::Poisoned
            } else {
                GuardedWriteOutcome::CancelledBeforeWrite
            };
        }
        if poisoned.load(Ordering::Acquire) {
            return GuardedWriteOutcome::Poisoned;
        }
        if cancel.is_cancelled() {
            return if attempted_os_write {
                GuardedWriteOutcome::Poisoned
            } else {
                GuardedWriteOutcome::CancelledBeforeWrite
            };
        }
        if clocks.tokio_now() >= cutoff.deadline() {
            return if attempted_os_write {
                GuardedWriteOutcome::Poisoned
            } else {
                GuardedWriteOutcome::ExpiredBeforeWrite
            };
        }
        // 3. For a verified fixture resume (`cont`), sample the restored route
        //    and immediately re-verify the full non-blocking guard set (with
        //    cancel before monotonic, covering the bounded watch read lock)
        //    before `pipe.write(bytes)` so neither route drift during step 1-2
        //    nor cutoff/cancel/poison closing during the route lookup can
        //    submit a write (or an additional write on `Interrupted` retry).
        if let Some(verify) = verifier
            && (!verify() || guards_closed())
        {
            return GuardedWriteOutcome::Poisoned;
        }
        attempted_os_write = true;
        match pipe.write(bytes) {
            Ok(written) if written == bytes.len() => break,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Ok(_) | Err(_) => return GuardedWriteOutcome::Poisoned,
        }
    }
    // Mirror the pre-write sequence post-write: full guard set, then optional
    // verifier, then the full guard set again (monotonic last) so any guard
    // closing during the post-write route lookup still poisons the channel.
    if guards_closed() {
        return GuardedWriteOutcome::Poisoned;
    }
    if let Some(verify) = verifier
        && (!verify() || guards_closed())
    {
        return GuardedWriteOutcome::Poisoned;
    }
    GuardedWriteOutcome::Written
}

#[cfg(all(test, windows, target_arch = "x86_64"))]
pub(crate) type WorkerHook = Arc<dyn Fn() + Send + Sync>;

#[cfg(all(test, windows, target_arch = "x86_64"))]
#[derive(Default)]
pub(crate) struct GuardedWorkerHooks {
    before_guarded_write: std::sync::Mutex<Option<WorkerHook>>,
    before_drop_startup_input: std::sync::Mutex<Option<WorkerHook>>,
}

#[cfg(all(test, windows, target_arch = "x86_64"))]
impl GuardedWorkerHooks {
    pub(crate) fn set_before_guarded_write(&self, hook: Option<WorkerHook>) {
        *self.before_guarded_write.lock().expect("worker hook mutex") = hook;
    }

    pub(crate) fn on_before_guarded_write(&self) {
        let hook = self
            .before_guarded_write
            .lock()
            .expect("worker hook mutex")
            .clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    pub(crate) fn set_before_drop_startup_input(&self, hook: Option<WorkerHook>) {
        *self
            .before_drop_startup_input
            .lock()
            .expect("worker hook mutex") = hook;
    }

    pub(crate) fn on_before_drop_startup_input(&self) {
        let hook = self
            .before_drop_startup_input
            .lock()
            .expect("worker hook mutex")
            .clone();
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// Caller-side drop guard armed when a guarded command is handed to the worker
/// queue. If the awaiting future is dropped or unwound before receiving and
/// consuming the worker's acknowledgement (including after the worker published
/// `Ok(())` into the oneshot channel), `Drop` latches the shared poison flag so
/// no subsequent frame can be written.
struct PoisonOnUnconsumedAck<'a> {
    poisoned: &'a AtomicBool,
    consumed: bool,
}

impl Drop for PoisonOnUnconsumedAck<'_> {
    fn drop(&mut self) {
        if !self.consumed {
            self.poisoned.store(true, Ordering::Release);
        }
    }
}

/// Sender handle attached to an opted-in held QEMU stdin channel.
pub(crate) struct GuardedStdin {
    tx: mpsc::Sender<GuardedStdinCmd>,
    poisoned: Arc<AtomicBool>,
    clocks: Arc<dyn ClockSource>,
}

impl GuardedStdin {
    /// Requests the worker-acknowledged transition into guarded mode, which
    /// accounts for any earlier unguarded writes and permanently disables
    /// unguarded writes on the channel. Calling again once already cleanly in
    /// guarded mode is a verified no-op; a poisoned channel always refuses.
    pub(crate) async fn enter_guarded_mode(&self) -> Result<(), GuardedWriteError> {
        if self.is_poisoned() {
            return Err(GuardedWriteError::Poisoned);
        }
        let Ok(permit) = self.tx.reserve().await else {
            self.poison();
            return Err(GuardedWriteError::Poisoned);
        };
        if self.is_poisoned() {
            return Err(GuardedWriteError::Poisoned);
        }
        let (ack, reply) = oneshot::channel();
        let mut ack_guard = PoisonOnUnconsumedAck {
            poisoned: &self.poisoned,
            consumed: false,
        };
        permit.send(GuardedStdinCmd::EnterGuarded { ack });
        match reply.await {
            Ok(Ok(())) => {
                if self.is_poisoned() {
                    return Err(GuardedWriteError::Poisoned);
                }
                ack_guard.consumed = true;
                Ok(())
            }
            Ok(Err(error)) => {
                if error == GuardedWriteError::Poisoned {
                    self.poison();
                } else {
                    ack_guard.consumed = true;
                }
                Err(error)
            }
            Err(_) => {
                self.poison();
                Err(GuardedWriteError::Poisoned)
            }
        }
    }

    /// Enqueues one complete, bounded frame carrying `cutoff` and awaits the
    /// worker's post-write acknowledgement.
    pub(crate) async fn write_guarded(
        &self,
        frame: Vec<u8>,
        cutoff: TrialCutoff,
    ) -> Result<(), GuardedWriteError> {
        self.write_guarded_verified(frame, cutoff, None).await
    }

    pub(crate) async fn write_guarded_verified(
        &self,
        frame: Vec<u8>,
        cutoff: TrialCutoff,
        verifier: Option<Box<WriteVerifier>>,
    ) -> Result<(), GuardedWriteError> {
        if self.is_poisoned() {
            return Err(GuardedWriteError::Poisoned);
        }
        if frame.is_empty() || frame.len() > MAX_GUARDED_FRAME_BYTES {
            self.poison();
            return Err(GuardedWriteError::Poisoned);
        }
        let Ok(permit) = self.tx.reserve().await else {
            self.poison();
            return Err(GuardedWriteError::Poisoned);
        };
        if self.is_poisoned() {
            return Err(GuardedWriteError::Poisoned);
        }
        let (ack, reply) = oneshot::channel();
        let mut ack_guard = PoisonOnUnconsumedAck {
            poisoned: &self.poisoned,
            consumed: false,
        };
        permit.send(GuardedStdinCmd::WriteGuarded {
            frame,
            cutoff,
            verifier,
            ack,
        });
        match reply.await {
            Ok(Ok(())) => {
                if self.is_poisoned() {
                    return Err(GuardedWriteError::Poisoned);
                }
                ack_guard.consumed = true;
                Ok(())
            }
            Ok(Err(error)) => {
                if error == GuardedWriteError::Poisoned {
                    self.poison();
                } else {
                    ack_guard.consumed = true;
                }
                Err(error)
            }
            Err(_) => {
                self.poison();
                Err(GuardedWriteError::Poisoned)
            }
        }
    }

    pub(crate) fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Acquire)
    }

    pub(crate) fn poison(&self) {
        self.poisoned.store(true, Ordering::Release);
    }

    /// Clones the shared poison latch so a handoff guard can latch poison even
    /// after transferring `GuardedStdin` ownership into guarded entry.
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    pub(crate) fn poison_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.poisoned)
    }

    /// Checks only the boot-uptime axis of `cutoff` when carried. Equality
    /// means closed.
    pub(crate) fn uptime_open(&self, cutoff: TrialCutoff) -> bool {
        cutoff
            .uptime_ms()
            .is_none_or(|limit| self.clocks.uptime_ms() < limit)
    }

    /// Checks only the monotonic axis of `cutoff` against this channel's
    /// shared `ClockSource`. Equality means closed.
    pub(crate) fn monotonic_open(&self, cutoff: TrialCutoff) -> bool {
        self.clocks.tokio_now() < cutoff.deadline()
    }

    /// Synchronously enqueues `EnterGuarded` into the bounded channel so tests
    /// can deterministically order enqueue before unparking a worker.
    #[cfg(all(test, windows, target_arch = "x86_64"))]
    pub(crate) fn enqueue_enter_guarded(&self) -> oneshot::Receiver<Result<(), GuardedWriteError>> {
        let (ack, reply) = oneshot::channel();
        self.tx
            .try_send(GuardedStdinCmd::EnterGuarded { ack })
            .expect("guarded queue has capacity");
        reply
    }

    /// Synchronously enqueues `WriteGuarded` into the bounded channel so tests
    /// can deterministically order queued frames against poison transitions.
    #[cfg(all(test, windows, target_arch = "x86_64"))]
    pub(crate) fn enqueue_write_guarded(
        &self,
        frame: Vec<u8>,
        cutoff: TrialCutoff,
    ) -> oneshot::Receiver<Result<(), GuardedWriteError>> {
        self.enqueue_write_guarded_verified(frame, cutoff, None)
    }

    /// Synchronously enqueues a verified `WriteGuarded` into the bounded
    /// channel so tests can drop the ack receiver deterministically during a
    /// verifier callback.
    #[cfg(all(test, windows, target_arch = "x86_64"))]
    pub(crate) fn enqueue_write_guarded_verified(
        &self,
        frame: Vec<u8>,
        cutoff: TrialCutoff,
        verifier: Option<Box<WriteVerifier>>,
    ) -> oneshot::Receiver<Result<(), GuardedWriteError>> {
        let (ack, reply) = oneshot::channel();
        self.tx
            .try_send(GuardedStdinCmd::WriteGuarded {
                frame,
                cutoff,
                verifier,
                ack,
            })
            .expect("guarded queue has capacity");
        reply
    }
}

/// Worker side installed only on an opted-in held QEMU stdin worker.
pub(crate) struct GuardedStdinQueue {
    pub(crate) rx: mpsc::Receiver<GuardedStdinCmd>,
    pub(crate) poisoned: Arc<AtomicBool>,
    pub(crate) clocks: Arc<dyn ClockSource>,
    #[cfg(all(test, windows, target_arch = "x86_64"))]
    pub(crate) hooks: Arc<GuardedWorkerHooks>,
}

impl GuardedStdinQueue {
    pub(crate) fn pair(clocks: Arc<dyn ClockSource>) -> (GuardedStdin, Self) {
        let (tx, rx) = mpsc::channel(GUARDED_QUEUE_CAPACITY);
        let poisoned = Arc::new(AtomicBool::new(false));
        (
            GuardedStdin {
                tx,
                poisoned: Arc::clone(&poisoned),
                clocks: Arc::clone(&clocks),
            },
            Self {
                rx,
                poisoned,
                clocks,
                #[cfg(all(test, windows, target_arch = "x86_64"))]
                hooks: Arc::new(GuardedWorkerHooks::default()),
            },
        )
    }

    #[cfg(all(test, windows, target_arch = "x86_64"))]
    pub(crate) fn pair_with_hooks(
        clocks: Arc<dyn ClockSource>,
        hooks: Arc<GuardedWorkerHooks>,
    ) -> (GuardedStdin, Self) {
        let (tx, rx) = mpsc::channel(GUARDED_QUEUE_CAPACITY);
        let poisoned = Arc::new(AtomicBool::new(false));
        (
            GuardedStdin {
                tx,
                poisoned: Arc::clone(&poisoned),
                clocks: Arc::clone(&clocks),
            },
            Self {
                rx,
                poisoned,
                clocks,
                hooks,
            },
        )
    }
}

#[cfg(test)]
mod tests;
