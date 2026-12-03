//! Opt-in guarded stdin worker and system dual-clock source for held QEMU
//! fixture launches.
//!
//! Only launches that explicitly attach a `GuardedStdinQueue` run this worker
//! on their existing held stdin pipe. Production, installer, and full-profile
//! launches keep `None` and stay on the unchanged `attach_stdio` worker loop.
use super::{Dispatch, DispatchGate, WorkerShutdown, WorkerStop, qualification::boot};
use crate::{
    service::Shutdown,
    vm::{
        qmp::{
            ChannelError, Qmp,
            guarded_stdin::{
                ClockSource, GuardedStdin, GuardedStdinCmd, GuardedStdinQueue, GuardedWriteError,
                GuardedWriteOutcome, PipeCancellation, TrialCutoff, write_guarded_pipe_verified,
            },
        },
        runtime::{InstallerFailureReason, NativeRefusal},
    },
};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf, duplex},
    sync::{mpsc, oneshot},
    time::Instant,
};

/// Shared gate serializing unguarded startup writes against guarded-mode entry.
///
/// Writers hold this mutex across the closed check and `DuplexStream` write;
/// `enter_guarded` sets `closed = true` under the same mutex BEFORE probing or
/// dropping the reader. No accepted unguarded write can ever land between the
/// empty-buffer check and closing the startup stream.
pub(super) struct StartupWriteGate {
    closed: Mutex<bool>,
}

impl StartupWriteGate {
    fn new() -> Self {
        Self {
            closed: Mutex::new(false),
        }
    }

    pub(super) fn close(&self) {
        *self.closed.lock().unwrap_or_else(PoisonError::into_inner) = true;
    }
}

/// Unguarded startup writer for an opted-in guarded stdin channel.
///
/// Once guarded mode is entered, `StartupWriteGate::close` permanently causes
/// every write on this handle to return `BrokenPipe` with zero bytes written.
/// Any subsequent QMP commands on the channel (including future #523 commands)
/// must go through `GuardedStdin`.
pub(super) struct StartupStdinWriter {
    stream: DuplexStream,
    gate: Arc<StartupWriteGate>,
}

fn startup_closed_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "unguarded stdin permanently closed for guarded mode",
    )
}

impl AsyncWrite for StartupStdinWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let closed = this
            .gate
            .closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *closed {
            return Poll::Ready(Err(startup_closed_error()));
        }
        Pin::new(&mut this.stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let closed = this
            .gate
            .closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *closed {
            return Poll::Ready(Err(startup_closed_error()));
        }
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let closed = this
            .gate
            .closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *closed {
            return Poll::Ready(Err(startup_closed_error()));
        }
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let closed = this
            .gate
            .closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *closed {
            return Poll::Ready(Err(startup_closed_error()));
        }
        Pin::new(&mut this.stream).poll_write_vectored(cx, bufs)
    }
}

/// Creates a synchronized startup writer, reader, and close gate for an
/// opted-in guarded stdin worker.
pub(super) fn startup_stdin_pair() -> (StartupStdinWriter, DuplexStream, Arc<StartupWriteGate>) {
    let (stream, input) = duplex(8192);
    let gate = Arc::new(StartupWriteGate::new());
    (
        StartupStdinWriter {
            stream,
            gate: Arc::clone(&gate),
        },
        input,
        gate,
    )
}

/// Real dual-clock source on Windows, reading Tokio monotonic time on the
/// launch's runtime handle and boot uptime from `GetTickCount64`.
pub(super) struct SystemClocks {
    runtime: tokio::runtime::Handle,
}

impl SystemClocks {
    pub(super) fn new(runtime: tokio::runtime::Handle) -> Self {
        Self { runtime }
    }
}

impl ClockSource for SystemClocks {
    fn tokio_now(&self) -> Instant {
        let _guard = self.runtime.enter();
        Instant::now()
    }

    fn uptime_ms(&self) -> u64 {
        boot::uptime()
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum WorkerMode {
    Startup,
    Guarded,
    Done,
}

enum StartupEvent {
    Cancelled,
    Command(Option<GuardedStdinCmd>),
    Input(io::Result<usize>),
}

/// Ensures an unexpected worker unwind mid-write latches the shared poison flag.
struct PoisonOnUnwind {
    poisoned: Arc<AtomicBool>,
    in_flight: bool,
}

impl Drop for PoisonOnUnwind {
    fn drop(&mut self) {
        if self.in_flight {
            self.poisoned.store(true, Ordering::Release);
        }
    }
}

/// Non-blocking check for whether any unguarded bytes remain buffered in
/// `input` when entering guarded mode.
fn has_pending_input(input: &mut Option<DuplexStream>) -> bool {
    let Some(stream) = input.as_mut() else {
        return false;
    };
    let mut probe = [0u8; 1];
    let mut buf = ReadBuf::new(&mut probe);
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::new(stream).poll_read(&mut cx, &mut buf) {
        Poll::Ready(Ok(())) => !buf.filled().is_empty(),
        Poll::Ready(Err(_)) => true,
        Poll::Pending => false,
    }
}

async fn read_optional(input: &mut Option<DuplexStream>, bytes: &mut [u8]) -> io::Result<usize> {
    match input.as_mut() {
        Some(stream) => stream.read(bytes).await,
        None => std::future::pending().await,
    }
}

async fn recv_optional(
    commands: &mut Option<mpsc::Receiver<GuardedStdinCmd>>,
) -> Option<GuardedStdinCmd> {
    match commands.as_mut() {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

fn reject_queued(rx: &mut mpsc::Receiver<GuardedStdinCmd>, error: GuardedWriteError) {
    rx.close();
    while let Ok(cmd) = rx.try_recv() {
        match cmd {
            GuardedStdinCmd::EnterGuarded { ack } | GuardedStdinCmd::WriteGuarded { ack, .. } => {
                let _ = ack.send(Err(error));
            }
        }
    }
}

fn enter_guarded(
    state: &mut StartupState<'_, impl io::Write>,
    ack: oneshot::Sender<Result<(), GuardedWriteError>>,
) -> WorkerMode {
    // Atomically stop accepting unguarded startup writes BEFORE probing or
    // dropping `input`: every write that serialized before this close already
    // placed its bytes in `input`, and every write after gets `BrokenPipe`.
    state.startup_gate.close();
    let pending = has_pending_input(state.input);
    #[cfg(test)]
    state.hooks.on_before_drop_startup_input();
    drop(state.input.take());
    if state.cancel.is_cancelled() {
        let _ = ack.send(Err(GuardedWriteError::Cancelled));
        return WorkerMode::Done;
    }
    if pending || state.gate.current() != Dispatch::Idle || state.poisoned.load(Ordering::Acquire) {
        state.poisoned.store(true, Ordering::Release);
        let _ = ack.send(Err(GuardedWriteError::Poisoned));
        return WorkerMode::Done;
    }
    if ack.send(Ok(())).is_err() {
        // Caller dropped before observing guarded-entry confirmation: poison.
        state.poisoned.store(true, Ordering::Release);
        return WorkerMode::Done;
    }
    WorkerMode::Guarded
}

struct StartupState<'a, P> {
    pipe: &'a mut P,
    input: &'a mut Option<DuplexStream>,
    startup_gate: &'a StartupWriteGate,
    commands: &'a mut Option<mpsc::Receiver<GuardedStdinCmd>>,
    gate: &'a DispatchGate,
    poisoned: &'a AtomicBool,
    cancel: &'a WorkerShutdown,
    runtime: &'a tokio::runtime::Handle,
    bytes: &'a mut [u8; 4096],
    #[cfg(test)]
    hooks: &'a crate::vm::qmp::guarded_stdin::GuardedWorkerHooks,
}

fn poison_startup(state: &mut StartupState<'_, impl io::Write>) {
    state.startup_gate.close();
    drop(state.input.take());
    state.poisoned.store(true, Ordering::Release);
    if let Some(rx) = state.commands.as_mut() {
        reject_queued(rx, GuardedWriteError::Poisoned);
    }
}

fn step_startup<P: io::Write>(state: &mut StartupState<'_, P>) -> io::Result<WorkerMode> {
    if state.input.is_none() && state.commands.is_none() {
        return Ok(WorkerMode::Done);
    }
    let event = state.runtime.block_on(async {
        tokio::select! {
            biased;
            () = state.cancel.cancelled() => StartupEvent::Cancelled,
            cmd = recv_optional(state.commands), if state.commands.is_some() => {
                StartupEvent::Command(cmd)
            }
            result = read_optional(state.input, state.bytes), if state.input.is_some() => {
                StartupEvent::Input(result)
            }
        }
    });
    match event {
        StartupEvent::Cancelled => {
            state.startup_gate.close();
            if let Some(rx) = state.commands.as_mut() {
                reject_queued(rx, GuardedWriteError::Cancelled);
            }
            Ok(WorkerMode::Done)
        }
        StartupEvent::Command(None) => {
            *state.commands = None;
            Ok(WorkerMode::Startup)
        }
        StartupEvent::Command(Some(GuardedStdinCmd::EnterGuarded { ack })) => {
            let next = enter_guarded(state, ack);
            if next == WorkerMode::Done
                && let Some(rx) = state.commands.as_mut()
            {
                let err = if state.cancel.is_cancelled() {
                    GuardedWriteError::Cancelled
                } else {
                    GuardedWriteError::Poisoned
                };
                reject_queued(rx, err);
            }
            Ok(next)
        }
        StartupEvent::Command(Some(GuardedStdinCmd::WriteGuarded { ack, .. })) => {
            let _ = ack.send(Err(GuardedWriteError::Poisoned));
            poison_startup(state);
            Ok(WorkerMode::Done)
        }
        StartupEvent::Input(Ok(0)) => {
            *state.input = None;
            Ok(WorkerMode::Startup)
        }
        StartupEvent::Input(Ok(count)) => {
            if state.poisoned.load(Ordering::Acquire) || !state.gate.begin_write() {
                poison_startup(state);
                return Ok(WorkerMode::Done);
            }
            #[cfg(test)]
            state.gate.checkpoint(true);
            let written = state
                .gate
                .write_pipe(state.pipe, &state.bytes[..count], state.cancel);
            #[cfg(test)]
            state.gate.checkpoint(false);
            state.gate.end_write(matches!(written, Ok(true)));
            match written {
                Ok(true) if !state.gate.tripped() => Ok(WorkerMode::Startup),
                Ok(_) => {
                    poison_startup(state);
                    Ok(WorkerMode::Done)
                }
                Err(error)
                    if state.cancel.is_cancelled() || error.kind() == io::ErrorKind::BrokenPipe =>
                {
                    poison_startup(state);
                    Ok(WorkerMode::Done)
                }
                Err(error) => {
                    poison_startup(state);
                    Err(error)
                }
            }
        }
        StartupEvent::Input(Err(error)) => {
            poison_startup(state);
            Err(error)
        }
    }
}

struct GuardedState<'a, P> {
    pipe: &'a mut P,
    rx: &'a mut mpsc::Receiver<GuardedStdinCmd>,
    clocks: &'a dyn ClockSource,
    poisoned: &'a AtomicBool,
    unwind: &'a mut PoisonOnUnwind,
    cancel: &'a WorkerShutdown,
    runtime: &'a tokio::runtime::Handle,
    #[cfg(test)]
    hooks: &'a crate::vm::qmp::guarded_stdin::GuardedWorkerHooks,
}

fn step_guarded<P: io::Write>(state: &mut GuardedState<'_, P>) -> WorkerMode {
    let next = state.runtime.block_on(async {
        tokio::select! {
            biased;
            () = state.cancel.cancelled() => None,
            cmd = state.rx.recv() => Some(cmd),
        }
    });
    let Some(Some(cmd)) = next else {
        if state.cancel.is_cancelled() {
            reject_queued(state.rx, GuardedWriteError::Cancelled);
        }
        return WorkerMode::Done;
    };
    match cmd {
        GuardedStdinCmd::EnterGuarded { ack } => {
            // Unguarded writes are already permanently disabled and any prior
            // guarded frame completed before this FIFO message arrived.
            if state.cancel.is_cancelled() {
                let _ = ack.send(Err(GuardedWriteError::Cancelled));
                reject_queued(state.rx, GuardedWriteError::Cancelled);
                return WorkerMode::Done;
            }
            if state.poisoned.load(Ordering::Acquire) {
                let _ = ack.send(Err(GuardedWriteError::Poisoned));
                reject_queued(state.rx, GuardedWriteError::Poisoned);
                return WorkerMode::Done;
            }
            if ack.send(Ok(())).is_err() {
                state.poisoned.store(true, Ordering::Release);
                reject_queued(state.rx, GuardedWriteError::Poisoned);
                return WorkerMode::Done;
            }
            WorkerMode::Guarded
        }
        GuardedStdinCmd::WriteGuarded {
            frame,
            cutoff,
            verifier,
            ack,
        } => {
            if state.poisoned.load(Ordering::Acquire) {
                let _ = ack.send(Err(GuardedWriteError::Poisoned));
                reject_queued(state.rx, GuardedWriteError::Poisoned);
                return WorkerMode::Done;
            }
            #[cfg(test)]
            state.hooks.on_before_guarded_write();
            state.unwind.in_flight = true;
            let outcome = write_guarded_pipe_verified(
                state.pipe,
                (&frame, verifier.as_deref()),
                cutoff,
                state.clocks,
                state.poisoned,
                state.cancel,
                || ack.is_closed(),
            );
            state.unwind.in_flight = false;
            match outcome {
                GuardedWriteOutcome::Written => {
                    if state.poisoned.load(Ordering::Acquire) {
                        let _ = ack.send(Err(GuardedWriteError::Poisoned));
                        reject_queued(state.rx, GuardedWriteError::Poisoned);
                        WorkerMode::Done
                    } else if ack.send(Ok(())).is_err() {
                        // Caller dropped before observing the acknowledgement:
                        // delivery outcome is unknown to the caller, so poison
                        // the channel and refuse every queued/future command.
                        state.poisoned.store(true, Ordering::Release);
                        reject_queued(state.rx, GuardedWriteError::Poisoned);
                        WorkerMode::Done
                    } else {
                        WorkerMode::Guarded
                    }
                }
                GuardedWriteOutcome::ExpiredBeforeWrite => {
                    let _ = ack.send(Err(GuardedWriteError::Expired));
                    reject_queued(state.rx, GuardedWriteError::Expired);
                    WorkerMode::Done
                }
                GuardedWriteOutcome::CancelledBeforeWrite => {
                    let _ = ack.send(Err(GuardedWriteError::Cancelled));
                    reject_queued(state.rx, GuardedWriteError::Cancelled);
                    WorkerMode::Done
                }
                GuardedWriteOutcome::Poisoned => {
                    state.poisoned.store(true, Ordering::Release);
                    let _ = ack.send(Err(GuardedWriteError::Poisoned));
                    reject_queued(state.rx, GuardedWriteError::Poisoned);
                    WorkerMode::Done
                }
            }
        }
    }
}

/// Runs the guarded stdin worker on `pipe`.
///
/// Generic over `P: io::Write` so deterministic tests exercise the exact
/// production worker loop with injected clocks and fake or real OS pipes.
pub(super) fn run_guarded_stdin_worker<P: io::Write>(
    mut pipe: P,
    input: DuplexStream,
    startup_gate: &StartupWriteGate,
    queue: GuardedStdinQueue,
    gate: &Arc<DispatchGate>,
    cancel: impl Into<WorkerShutdown>,
    runtime: &tokio::runtime::Handle,
) -> io::Result<()> {
    let cancel = cancel.into();
    let GuardedStdinQueue {
        rx,
        poisoned,
        clocks,
        #[cfg(test)]
        hooks,
    } = queue;
    let _stopped = WorkerStop(Arc::clone(gate));
    let mut unwind = PoisonOnUnwind {
        poisoned: Arc::clone(&poisoned),
        in_flight: false,
    };
    let mut input = Some(input);
    let mut commands = Some(rx);
    let mut mode = WorkerMode::Startup;
    let mut bytes = [0u8; 4096];

    while !cancel.is_cancelled() {
        match mode {
            WorkerMode::Startup => {
                let mut state = StartupState {
                    pipe: &mut pipe,
                    input: &mut input,
                    startup_gate,
                    commands: &mut commands,
                    gate,
                    poisoned: &poisoned,
                    cancel: &cancel,
                    runtime,
                    bytes: &mut bytes,
                    #[cfg(test)]
                    hooks: &hooks,
                };
                mode = step_startup(&mut state)?;
            }
            WorkerMode::Guarded => {
                let Some(rx) = commands.as_mut() else {
                    break;
                };
                let mut state = GuardedState {
                    pipe: &mut pipe,
                    rx,
                    clocks: &*clocks,
                    poisoned: &poisoned,
                    unwind: &mut unwind,
                    cancel: &cancel,
                    runtime,
                    #[cfg(test)]
                    hooks: &hooks,
                };
                mode = step_guarded(&mut state);
            }
            WorkerMode::Done => break,
        }
    }
    startup_gate.close();
    Ok(())
}

/// Drop-safe owner for startup `cont` settlement and guarded-stdin entry.
///
/// Constructed BEFORE entering `monitor_running` or awaiting `cont`, and stays
/// ARMED until `finish()` is called AFTER `monitor_running` has accepted the
/// launch past its terminal `observe()` and `check()`. Any refusal,
/// cancellation, timeout, or dropped future â€” before polling, after the `cont`
/// reply while awaiting `DispatchGate::settle`, during `enter_guarded_mode`, or
/// at the outer monitor's terminal check â€” immediately poisons `GuardedStdin`
/// before closing `Qmp`'s stream.
pub(super) struct GuardedContHandoff<R, W> {
    qmp: Option<Qmp<R, W>>,
    guarded: Option<GuardedStdin>,
    poisoned: Arc<AtomicBool>,
    entered: bool,
    accepted: bool,
}

impl<R, W> GuardedContHandoff<R, W> {
    pub(super) fn new(qmp: Qmp<R, W>, guarded: GuardedStdin) -> Self {
        let poisoned = guarded.poison_flag();
        Self {
            qmp: Some(qmp),
            guarded: Some(guarded),
            poisoned,
            entered: false,
            accepted: false,
        }
    }

    /// Disarms the handoff guard ONLY after the outer monitor has accepted the
    /// launch past its terminal checks.
    pub(super) fn finish(mut self) -> Qmp<R, W> {
        debug_assert!(
            self.entered,
            "handoff finished before guarded mode was entered"
        );
        self.accepted = true;
        self.qmp.take().expect("qmp retained until finish")
    }

    #[cfg(test)]
    pub(super) fn is_stream_closed(&self) -> bool {
        self.qmp.as_ref().is_none_or(Qmp::is_stream_closed)
    }
}

impl<R, W> Drop for GuardedContHandoff<R, W> {
    fn drop(&mut self) {
        if !self.accepted {
            if let Some(guarded) = self.guarded.take() {
                guarded.poison();
            }
            self.poisoned.store(true, Ordering::Release);
            if let Some(qmp) = self.qmp.as_mut() {
                qmp.close_stream();
            }
            self.qmp = None;
        }
    }
}

/// Dispatches startup `cont`, awaits `DispatchGate` worker settlement, and
/// enters guarded stdin mode under one drop-safe guard.
///
/// Any cancellation, timeout, error, or dropped future from before `cont`
/// settlement through guarded entry immediately poisons `GuardedStdin` and
/// consumes `Qmp`'s stream. Leaves `handoff` ARMED (`accepted == false`) so
/// any subsequent refusal by the outer monitor's terminal checks still poisons
/// `GuardedStdin` before closing the stream.
pub(super) async fn dispatch_cont_and_enter_guarded<R, W>(
    gate: &Arc<DispatchGate>,
    handoff: &mut GuardedContHandoff<R, W>,
    cancel: &Shutdown,
    revalidate: &mut impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
    cutoff: TrialCutoff,
) -> Result<(), InstallerFailureReason>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    struct AbortOnExit<'a, R, W> {
        handoff: &'a mut GuardedContHandoff<R, W>,
        completed: bool,
    }

    impl<R, W> Drop for AbortOnExit<'_, R, W> {
        fn drop(&mut self) {
            if !self.completed {
                if let Some(guarded) = self.handoff.guarded.take() {
                    guarded.poison();
                }
                self.handoff.poisoned.store(true, Ordering::Release);
                if let Some(qmp) = self.handoff.qmp.as_mut() {
                    qmp.close_stream();
                }
            }
        }
    }

    let mut guard = AbortOnExit {
        handoff,
        completed: false,
    };
    let qmp = guard
        .handoff
        .qmp
        .as_mut()
        .ok_or_else(|| InstallerFailureReason::from(ChannelError::Closed))?;
    let mut refused = None;
    let gate_ref = Arc::clone(gate);
    let released = qmp
        .release_startup_hold(cancel, || {
            let armed = revalidate().and_then(|captured| {
                gate_ref.arm_until(captured, Some(cutoff.deadline().into_std()))
            });
            match armed {
                Ok(()) => true,
                Err(reason) => {
                    refused = Some(reason);
                    false
                }
            }
        })
        .await;
    released
        .map_err(|error| refused.map_or_else(|| error.into(), InstallerFailureReason::Native))?;

    // Wait for the stdin worker to finish writing `cont` and return the gate
    // to `Idle`. `guard` is armed across this await so any cancel, timeout, or
    // outer drop immediately poisons `GuardedStdin` and consumes `qmp`'s stream.
    let grace = Duration::from_secs(2);
    tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(InstallerFailureReason::Cancelled),
        () = tokio::time::sleep_until(cutoff.deadline()) => return Err(InstallerFailureReason::Timeout),
        result = gate.settle(grace) => result,
    }
    .map_err(InstallerFailureReason::Native)?;

    let guarded = guard
        .handoff
        .guarded
        .take()
        .ok_or_else(|| InstallerFailureReason::from(ChannelError::Unexpected))?;
    let qmp = guard
        .handoff
        .qmp
        .as_mut()
        .ok_or_else(|| InstallerFailureReason::from(ChannelError::Closed))?;
    qmp.enter_guarded_mode(guarded, cancel, cutoff)
        .await
        .map_err(InstallerFailureReason::from)?;
    // Mark guarded entry complete while keeping `handoff.accepted == false`
    // until the outer monitor accepts the launch and calls `handoff.finish()`.
    guard.handoff.entered = true;
    guard.completed = true;
    Ok(())
}

/// Runs `dispatch_cont_and_enter_guarded` inside `monitor_running`, keeping
/// `handoff` owned and armed across `monitor_running`'s terminal `observe()`
/// and `check()`. Any refusal before, during, or at the monitor's terminal
/// check drops the armed `GuardedContHandoff`, latching poison before closing
/// the stream.
pub(super) async fn monitor_cont_and_enter_guarded<R, W>(
    gate: &Arc<DispatchGate>,
    handoff: GuardedContHandoff<R, W>,
    cancel: &Shutdown,
    revalidate: &mut impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
    observe: impl FnMut() -> Result<(), NativeRefusal>,
    cutoff: TrialCutoff,
) -> Result<Qmp<R, W>, NativeRefusal>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let handoff = super::monitor_running(
        async move {
            let mut handoff = handoff;
            dispatch_cont_and_enter_guarded(gate, &mut handoff, cancel, revalidate, cutoff)
                .await
                .map_err(|error| match error {
                    InstallerFailureReason::Native(reason) => reason,
                    _ => NativeRefusal::QmpUnverified,
                })?;
            Ok(handoff)
        },
        observe,
        cancel,
        cutoff.deadline(),
        |_| NativeRefusal::QmpUnverified,
    )
    .await?;
    Ok(handoff.finish())
}

#[cfg(test)]
mod tests;
