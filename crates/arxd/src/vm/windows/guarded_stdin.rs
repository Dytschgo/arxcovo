//! Opt-in guarded stdin worker and system dual-clock source for held QEMU
//! fixture launches.
//!
//! Only launches that explicitly attach a `GuardedStdinQueue` run this worker
//! on their existing held stdin pipe. Production, installer, and full-profile
//! launches keep `None` and stay on the unchanged `attach_stdio` worker loop.
use super::{Dispatch, DispatchGate, WorkerStop, qualification::boot};
use crate::{
    service::Shutdown,
    vm::qmp::guarded_stdin::{
        ClockSource, GuardedStdinCmd, GuardedStdinQueue, GuardedWriteError, GuardedWriteOutcome,
        write_guarded_pipe,
    },
};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, DuplexStream, ReadBuf},
    sync::{mpsc, oneshot},
    time::Instant,
};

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
    while let Ok(cmd) = rx.try_recv() {
        match cmd {
            GuardedStdinCmd::EnterGuarded { ack } | GuardedStdinCmd::WriteGuarded { ack, .. } => {
                let _ = ack.send(Err(error));
            }
        }
    }
}

fn enter_guarded(
    input: &mut Option<DuplexStream>,
    gate: &DispatchGate,
    poisoned: &AtomicBool,
    cancel: &Shutdown,
    ack: oneshot::Sender<Result<(), GuardedWriteError>>,
) -> WorkerMode {
    let pending = has_pending_input(input);
    // Permanently drop the unguarded reader BEFORE acknowledging so later
    // writes on the DuplexStream fail with BrokenPipe and write zero bytes.
    drop(input.take());
    if cancel.is_cancelled() {
        let _ = ack.send(Err(GuardedWriteError::Cancelled));
        return WorkerMode::Done;
    }
    if pending || gate.current() != Dispatch::Idle || poisoned.load(Ordering::Acquire) {
        poisoned.store(true, Ordering::Release);
        let _ = ack.send(Err(GuardedWriteError::Poisoned));
        return WorkerMode::Done;
    }
    let _ = ack.send(Ok(()));
    WorkerMode::Guarded
}

struct StartupState<'a, P> {
    pipe: &'a mut P,
    input: &'a mut Option<DuplexStream>,
    commands: &'a mut Option<mpsc::Receiver<GuardedStdinCmd>>,
    gate: &'a DispatchGate,
    poisoned: &'a AtomicBool,
    cancel: &'a Shutdown,
    runtime: &'a tokio::runtime::Handle,
    bytes: &'a mut [u8; 4096],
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
        StartupEvent::Cancelled => Ok(WorkerMode::Done),
        StartupEvent::Command(None) => {
            *state.commands = None;
            Ok(WorkerMode::Startup)
        }
        StartupEvent::Command(Some(GuardedStdinCmd::EnterGuarded { ack })) => {
            let next = enter_guarded(state.input, state.gate, state.poisoned, state.cancel, ack);
            if next == WorkerMode::Done
                && let Some(rx) = state.commands.as_mut()
            {
                reject_queued(rx, GuardedWriteError::Poisoned);
            }
            Ok(next)
        }
        StartupEvent::Command(Some(GuardedStdinCmd::WriteGuarded { ack, .. })) => {
            drop(state.input.take());
            state.poisoned.store(true, Ordering::Release);
            let _ = ack.send(Err(GuardedWriteError::Poisoned));
            if let Some(rx) = state.commands.as_mut() {
                reject_queued(rx, GuardedWriteError::Poisoned);
            }
            Ok(WorkerMode::Done)
        }
        StartupEvent::Input(Ok(0)) => {
            *state.input = None;
            Ok(WorkerMode::Startup)
        }
        StartupEvent::Input(Ok(count)) => {
            if !state.gate.begin_write() {
                state.poisoned.store(true, Ordering::Release);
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
                    state.poisoned.store(true, Ordering::Release);
                    Ok(WorkerMode::Done)
                }
                Err(error)
                    if state.cancel.is_cancelled() || error.kind() == io::ErrorKind::BrokenPipe =>
                {
                    state.poisoned.store(true, Ordering::Release);
                    Ok(WorkerMode::Done)
                }
                Err(error) => {
                    state.poisoned.store(true, Ordering::Release);
                    Err(error)
                }
            }
        }
        StartupEvent::Input(Err(error)) => {
            state.poisoned.store(true, Ordering::Release);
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
    cancel: &'a Shutdown,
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
        return WorkerMode::Done;
    };
    match cmd {
        GuardedStdinCmd::EnterGuarded { ack } => {
            // Unguarded writes are already permanently disabled and any prior
            // guarded frame completed before this FIFO message arrived.
            if state.cancel.is_cancelled() {
                let _ = ack.send(Err(GuardedWriteError::Cancelled));
                return WorkerMode::Done;
            }
            if state.poisoned.load(Ordering::Acquire) {
                let _ = ack.send(Err(GuardedWriteError::Poisoned));
                reject_queued(state.rx, GuardedWriteError::Poisoned);
                return WorkerMode::Done;
            }
            let _ = ack.send(Ok(()));
            WorkerMode::Guarded
        }
        GuardedStdinCmd::WriteGuarded { frame, cutoff, ack } => {
            #[cfg(test)]
            state.hooks.on_before_guarded_write();
            state.unwind.in_flight = true;
            let outcome = write_guarded_pipe(
                state.pipe,
                &frame,
                cutoff,
                state.clocks,
                state.cancel,
                || ack.is_closed(),
            );
            state.unwind.in_flight = false;
            match outcome {
                GuardedWriteOutcome::Written => {
                    let _ = ack.send(Ok(()));
                    WorkerMode::Guarded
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
    queue: GuardedStdinQueue,
    gate: Arc<DispatchGate>,
    cancel: Shutdown,
    runtime: tokio::runtime::Handle,
) -> io::Result<()> {
    let GuardedStdinQueue {
        rx,
        poisoned,
        clocks,
        #[cfg(test)]
        hooks,
    } = queue;
    let _stopped = WorkerStop(Arc::clone(&gate));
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
                    commands: &mut commands,
                    gate: &gate,
                    poisoned: &poisoned,
                    cancel: &cancel,
                    runtime: &runtime,
                    bytes: &mut bytes,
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
                    runtime: &runtime,
                    #[cfg(test)]
                    hooks: &hooks,
                };
                mode = step_guarded(&mut state);
            }
            WorkerMode::Done => break,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
