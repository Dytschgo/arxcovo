//! Blocking anonymous-pipe worker threads, startup `cont` dispatch gate, and stdio bridges.

use super::{BootIo, Stdio, guarded_stdin};
use crate::{
    service::Shutdown,
    vm::{
        qmp::guarded_stdin::{GuardedStdinQueue, PipeCancellation},
        runtime::{FRESHNESS, NativeRefusal},
    },
};
use std::{fs::File, io, os::windows::io::AsRawHandle, time::Duration};
use windows_sys::Win32::System::IO::CancelSynchronousIo;

pub(super) struct Worker(pub(super) std::thread::JoinHandle<io::Result<()>>);

impl Worker {
    pub(super) fn start(
        name: &str,
        work: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) -> io::Result<Self> {
        std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(work)
            .map(Self)
    }

    pub(super) fn cancel_io(&self) {
        // The retained thread handle belongs to this one synchronous I/O worker.
        unsafe { CancelSynchronousIo(self.0.as_raw_handle()) };
    }
}

/// Pipe workers hold only a receiver. Closing the owner wakes an idle worker
/// even when another thread is holding a read guard on the watch value.
pub(super) struct WorkerShutdown(pub(super) tokio::sync::watch::Receiver<bool>);

impl From<&Shutdown> for WorkerShutdown {
    fn from(cancel: &Shutdown) -> Self {
        Self(cancel.subscribe())
    }
}

impl PipeCancellation for WorkerShutdown {
    fn is_cancelled(&self) -> bool {
        self.0.has_changed().is_err() || *self.0.borrow()
    }
}

impl WorkerShutdown {
    pub(super) async fn cancelled(&self) {
        let _ = self.0.clone().wait_for(|cancelled| *cancelled).await;
    }
}

#[derive(Default)]
pub(super) struct WorkerSet {
    pub(super) cancel: Shutdown,
    pub(super) workers: Vec<Worker>,
    pub(super) release: WorkerRelease,
}

#[derive(Default, PartialEq, Eq)]
pub(super) enum WorkerRelease {
    #[default]
    Ordinary,
    GuardedPending,
    GuardedReleased,
}

impl WorkerSet {
    pub(super) fn stop(&self) {
        self.cancel.cancel();
        self.cancel_io();
    }

    pub(super) fn cancel_io(&self) {
        for worker in &self.workers {
            worker.cancel_io();
        }
    }

    pub(super) async fn wait_stopped(&self, deadline: tokio::time::Instant) -> io::Result<()> {
        while self.workers.iter().any(|worker| !worker.0.is_finished()) {
            // A cancellation can race a worker entering its next system call.
            // Repeat until the threads finish or the launch must be quarantined.
            self.stop();
            if tokio::time::Instant::now() >= deadline {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            tokio::time::sleep_until(
                deadline.min(tokio::time::Instant::now() + Duration::from_millis(5)),
            )
            .await;
        }
        Ok(())
    }

    pub(super) async fn join(mut self, deadline: tokio::time::Instant) -> io::Result<()> {
        match self.join_all(deadline).await? {
            WorkersEnded { failed: false } => Ok(()),
            WorkersEnded { failed: true } => Err(io::Error::other("stdio worker failed")),
        }
    }

    /// Joins every handle, even after one worker returned an error or
    /// panicked. A timeout keeps all handles for a later attempt. `Ok` proves
    /// that every worker ended; `failed` separately reports how they ended.
    pub(super) async fn join_all(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> io::Result<WorkersEnded> {
        self.wait_stopped(deadline).await?;
        let mut failed = false;
        for worker in self.workers.drain(..) {
            failed |= !matches!(worker.0.join(), Ok(Ok(())));
        }
        Ok(WorkersEnded { failed })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct WorkersEnded {
    pub(super) failed: bool,
}

impl Drop for WorkerSet {
    fn drop(&mut self) {
        if self.release == WorkerRelease::Ordinary {
            self.stop();
        } else {
            // Guarded Drop takes no application locks and joins no workers.
            // Dropping the last stop sender synchronously wakes workers in
            // Handle::block_on through Tokio's bounded internal waiter-list
            // and parking critical sections, as with other channel drops.
            self.cancel_io();
        }
    }
}

/// Evidence for host dispatch of the startup `cont`. Once armed, only the
/// stdin worker changes it, and it decides each transition at the pipe write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Dispatch {
    /// No startup window; writes are not tracked.
    Idle,
    /// A fresh sample allows dispatch until this deadline.
    Armed(std::time::Instant),
    /// A write started before the deadline and has not returned yet.
    Writing(std::time::Instant),
    /// Every write in the window started and completed before the deadline.
    WrittenInTime(std::time::Instant),
    /// The worker reached the pipe after the deadline and wrote nothing.
    Expired,
    /// A write completed late or failed, or the worker stopped mid-window.
    Ambiguous,
}

/// Freshness gate for the startup `cont`. Boot arms it from a fresh sample,
/// the stdin worker records what happened at each write, and boot accepts the
/// QMP acknowledgement only when the settled state is `WrittenInTime`. The
/// acknowledgement itself never changes the state. This bounds when the host
/// dispatches `cont`; when the guest starts executing belongs to QEMU.
pub(super) struct DispatchGate {
    pub(super) state: tokio::sync::watch::Sender<Dispatch>,
    clock: fn() -> std::time::Instant,
    #[cfg(test)]
    pub(super) test: GateHooks,
}

#[cfg(test)]
#[derive(Default)]
pub(super) struct GateHooks {
    /// Injected monotonic time; `None` uses the real clock.
    pub(super) clock: std::sync::Mutex<Option<std::time::Instant>>,
    /// Called with `true` before and `false` after each tracked write.
    pub(super) checkpoint: std::sync::Mutex<Option<Checkpoint>>,
    /// Signals the worker's attempt to acquire the dispatch-state lock.
    pub(super) before_write_lock: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

#[cfg(test)]
pub(super) type Checkpoint = Box<dyn Fn(bool) + Send>;

impl Default for DispatchGate {
    fn default() -> Self {
        Self {
            state: tokio::sync::watch::Sender::new(Dispatch::Idle),
            clock: std::time::Instant::now,
            #[cfg(test)]
            test: GateHooks::default(),
        }
    }
}

impl DispatchGate {
    pub(super) fn now(&self) -> std::time::Instant {
        #[cfg(test)]
        if let Some(now) = *self.test.clock.lock().unwrap() {
            return now;
        }
        (self.clock)()
    }

    #[cfg(test)]
    pub(super) fn checkpoint(&self, before_write: bool) {
        if let Some(hook) = &*self.test.checkpoint.lock().unwrap() {
            hook(before_write);
        }
    }

    pub(super) fn current(&self) -> Dispatch {
        *self.state.borrow()
    }

    /// Boot: arm from a sample captured after the prelaunch status receipt.
    /// A stale sample, or a gate that is not idle, refuses without arming.
    pub(super) fn arm(&self, captured: std::time::Instant) -> Result<(), NativeRefusal> {
        self.arm_until(captured, None)
    }

    pub(super) fn arm_until(
        &self,
        captured: std::time::Instant,
        cutoff: Option<std::time::Instant>,
    ) -> Result<(), NativeRefusal> {
        let deadline = captured + FRESHNESS;
        let deadline = cutoff.map_or(deadline, |cutoff| deadline.min(cutoff));
        let armed = self.state.send_if_modified(|state| {
            let now = self.now();
            if *state != Dispatch::Idle || now < captured || now >= deadline {
                return false;
            }
            *state = Dispatch::Armed(deadline);
            true
        });
        if armed {
            Ok(())
        } else {
            Err(NativeRefusal::ReservesUnverified)
        }
    }

    /// Worker: take write permission from the locked state. A timestamp
    /// observed while waiting for the lock cannot authorize a pipe write.
    pub(super) fn begin_write(&self) -> bool {
        #[cfg(test)]
        if let Some(signal) = self.test.before_write_lock.lock().unwrap().take() {
            let _ = signal.send(());
        }
        let mut start = false;
        self.state.send_modify(|state| match *state {
            Dispatch::Idle => start = true,
            Dispatch::Armed(deadline) | Dispatch::WrittenInTime(deadline) => {
                start = self.now() < deadline;
                *state = if start {
                    Dispatch::Writing(deadline)
                } else {
                    Dispatch::Expired
                };
            }
            // A single worker never overlaps writes; treat it as unknown.
            Dispatch::Writing(_) => *state = Dispatch::Ambiguous,
            Dispatch::Expired | Dispatch::Ambiguous => {}
        });
        start
    }

    /// Worker: recheck at the pipe handoff, including after a short write
    /// or interruption. Keep the state lock out of the blocking pipe call.
    pub(super) fn write_pipe(
        &self,
        pipe: &mut impl std::io::Write,
        mut bytes: &[u8],
        cancel: &impl PipeCancellation,
    ) -> io::Result<bool> {
        while !bytes.is_empty() {
            let current = self.state.borrow();
            if cancel.is_cancelled() {
                return Ok(false);
            }
            let fresh = match *current {
                Dispatch::Idle => true,
                Dispatch::Writing(deadline) => self.now() < deadline,
                _ => false,
            };
            drop(current);
            if !fresh {
                return Ok(false);
            }
            match pipe.write(bytes) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(written) => bytes = &bytes[written..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(true)
    }

    /// Worker: record whether the write it started completed in time.
    pub(super) fn end_write(&self, completed: bool) {
        self.state.send_modify(|state| {
            if let Dispatch::Writing(deadline) = *state {
                *state = if completed && self.now() < deadline {
                    Dispatch::WrittenInTime(deadline)
                } else {
                    Dispatch::Ambiguous
                };
            }
        });
    }

    /// Worker exit: an armed or in-flight window can no longer be confirmed.
    pub(super) fn worker_stopped(&self) {
        self.state.send_modify(|state| {
            if matches!(*state, Dispatch::Armed(_) | Dispatch::Writing(_)) {
                *state = Dispatch::Ambiguous;
            }
        });
    }

    pub(super) fn tripped(&self) -> bool {
        matches!(self.current(), Dispatch::Expired | Dispatch::Ambiguous)
    }

    /// Boot, after the QMP acknowledgement: wait until the worker has finished
    /// any write it started, then accept only `WrittenInTime` and disarm.
    /// Every other outcome leaves the gate tripped.
    pub(super) async fn settle(&self, limit: Duration) -> Result<(), NativeRefusal> {
        self.settle_observed(limit)
            .await
            .map_err(|_| NativeRefusal::ReservesUnverified)
    }

    pub(super) async fn settle_observed(&self, limit: Duration) -> Result<(), (Dispatch, bool)> {
        let mut watch = self.state.subscribe();
        let finished = matches!(
            tokio::time::timeout(
                limit,
                watch.wait_for(|state| !matches!(state, Dispatch::Writing(_)))
            )
            .await,
            Ok(Ok(_))
        );
        let mut refusal = None;
        self.state.send_modify(|state| match *state {
            Dispatch::WrittenInTime(_) if finished => *state = Dispatch::Idle,
            observed => {
                refusal = Some((observed, finished));
                if !matches!(observed, Dispatch::Expired | Dispatch::Ambiguous) {
                    *state = Dispatch::Ambiguous;
                }
            }
        });
        refusal.map_or(Ok(()), Err)
    }
}

/// Marks an armed window unconfirmable however the stdin worker exits.
pub(super) struct WorkerStop(pub(super) std::sync::Arc<DispatchGate>);

impl Drop for WorkerStop {
    fn drop(&mut self) {
        self.0.worker_stopped();
    }
}

/// Async end of the child's stdout. A native read failure in the output
/// worker crosses the bridge as an I/O error. The closed duplex half alone
/// would otherwise look like the peer's end of stream.
pub(super) struct PipeOutput {
    pub(super) stream: tokio::io::DuplexStream,
    pub(super) failed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl tokio::io::AsyncRead for PipeOutput {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::{sync::atomic::Ordering, task::Poll};
        let filled = buf.filled().len();
        let this = &mut *self;
        let polled = std::pin::Pin::new(&mut this.stream).poll_read(cx, buf);
        // Buffered bytes still drain first; only the end itself is classified.
        if matches!(polled, Poll::Ready(Ok(())))
            && buf.filled().len() == filled
            && buf.remaining() > 0
            && this.failed.load(Ordering::Acquire)
        {
            return Poll::Ready(Err(io::ErrorKind::Other.into()));
        }
        polled
    }
}

/// Stdout worker. It publishes a read failure before it closes the bridge,
/// so the reader classifies the end it observes as I/O, not EOF.
pub(super) fn start_output(
    mut pipe: impl std::io::Read + Send + 'static,
    cancel: WorkerShutdown,
    executor: tokio::runtime::Handle,
) -> io::Result<(PipeOutput, Worker)> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::AsyncWriteExt;

    let (stream, mut output) = tokio::io::duplex(8192);
    let failed = std::sync::Arc::new(AtomicBool::new(false));
    let outcome = failed.clone();
    let worker = Worker::start("arx-vm-output", move || {
        let mut bytes = [0; 4096];
        while !cancel.is_cancelled() {
            let count = match read_pipe(&mut pipe, &mut bytes, &cancel) {
                Ok(Some(count)) => count,
                Ok(None) => break,
                Err(error) => {
                    outcome.store(true, Ordering::Release);
                    drop(output);
                    return Err(error);
                }
            };
            let result = executor.block_on(async {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => Ok(()),
                    result = output.write_all(&bytes[..count]) => result,
                }
            });
            if result.is_err() {
                break;
            }
        }
        Ok(())
    })?;
    Ok((PipeOutput { stream, failed }, worker))
}

/// Asynchronous write end of the held child stdin pipe.
///
/// Production, installer, and full-profile launches use `Direct` (unchanged
/// `DuplexStream`); opted-in guarded fixture launches use `Guarded`, whose
/// startup writes close atomically with respect to `enter_guarded_mode()`.
pub(super) enum PipeInput {
    Direct(tokio::io::DuplexStream),
    Guarded(guarded_stdin::StartupStdinWriter),
}

impl tokio::io::AsyncWrite for PipeInput {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match &mut *self {
            Self::Direct(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            Self::Guarded(writer) => std::pin::Pin::new(writer).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            Self::Guarded(writer) => std::pin::Pin::new(writer).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            Self::Guarded(writer) => std::pin::Pin::new(writer).poll_shutdown(cx),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Direct(stream) => stream.is_write_vectored(),
            Self::Guarded(writer) => writer.is_write_vectored(),
        }
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        match &mut *self {
            Self::Direct(stream) => std::pin::Pin::new(stream).poll_write_vectored(cx, bufs),
            Self::Guarded(writer) => std::pin::Pin::new(writer).poll_write_vectored(cx, bufs),
        }
    }
}

/// Bounded asynchronous ends of the synchronous pipes. A full output buffer
/// applies backpressure, and stderr is drained without retaining peer bytes.
pub(super) fn start_stdio(
    stdio: Stdio,
    gate: std::sync::Arc<DispatchGate>,
) -> io::Result<(PipeOutput, PipeInput, WorkerSet)> {
    let mut workers = WorkerSet::default();
    let (read, write) = attach_stdio(stdio, gate, &mut workers)?;
    Ok((read, write, workers))
}

/// Every successfully started worker is recorded even if a later attach fails.
pub(super) fn attach_stdio(
    stdio: Stdio,
    gate: std::sync::Arc<DispatchGate>,
    set: &mut WorkerSet,
) -> io::Result<BootIo> {
    attach_stdio_with_guarded(stdio, gate, None, set)
}

/// Latches guarded-stdin poison if stdio attach or early launch validation
/// returns an error or unwinds before ownership transfers to `CheckedLaunchCore`.
pub(super) struct PoisonOnEarlyAttach(
    pub(super) Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
);

impl PoisonOnEarlyAttach {
    pub(super) fn take(&mut self) -> Option<std::sync::Arc<std::sync::atomic::AtomicBool>> {
        self.0.take()
    }
}

impl Drop for PoisonOnEarlyAttach {
    fn drop(&mut self) {
        if let Some(flag) = &self.0 {
            flag.store(true, std::sync::atomic::Ordering::Release);
        }
    }
}

/// Only opted-in fixture launches supply `guarded`; production QMP, installer,
/// and full-profile boots pass `None` and stay on the unchanged input worker.
pub(super) fn attach_stdio_with_guarded(
    stdio: Stdio,
    gate: std::sync::Arc<DispatchGate>,
    guarded: Option<GuardedStdinQueue>,
    set: &mut WorkerSet,
) -> io::Result<BootIo> {
    use tokio::io::{AsyncReadExt, duplex};

    let mut early_poison = PoisonOnEarlyAttach(
        guarded
            .as_ref()
            .map(|queue| std::sync::Arc::clone(&queue.poisoned)),
    );
    let runtime = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;

    if guarded.is_some() {
        set.release = WorkerRelease::GuardedPending;
    }
    let (reader, output) = start_output(
        File::from(stdio.output),
        WorkerShutdown::from(&set.cancel),
        runtime.clone(),
    )?;
    set.workers.push(output);
    let cancel = WorkerShutdown::from(&set.cancel);
    let (writer, input_worker) = if let Some(queue) = guarded {
        let (writer, input, startup_gate) = guarded_stdin::startup_stdin_pair();
        let worker = Worker::start("arx-vm-input", move || {
            guarded_stdin::run_guarded_stdin_worker(
                File::from(stdio.input),
                input,
                &startup_gate,
                queue,
                &gate,
                cancel,
                &runtime,
            )
        })?;
        (PipeInput::Guarded(writer), worker)
    } else {
        let (writer, mut input) = duplex(8192);
        let worker = Worker::start("arx-vm-input", move || {
            let _stopped = WorkerStop(gate.clone());
            let mut pipe = File::from(stdio.input);
            let mut bytes = [0; 4096];
            while !cancel.is_cancelled() {
                let count = runtime.block_on(async {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => Ok(0),
                        result = input.read(&mut bytes) => result,
                    }
                })?;
                if count == 0 || cancel.is_cancelled() {
                    break;
                }
                // Past the armed deadline nothing is written and stdin closes.
                if !gate.begin_write() {
                    break;
                }
                #[cfg(test)]
                gate.checkpoint(true);
                let written = gate.write_pipe(&mut pipe, &bytes[..count], &cancel);
                #[cfg(test)]
                gate.checkpoint(false);
                // The worker, not the QMP reply, records whether it was in time.
                gate.end_write(matches!(written, Ok(true)));
                match written {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(error)
                        if cancel.is_cancelled() || error.kind() == io::ErrorKind::BrokenPipe =>
                    {
                        break;
                    }
                    Err(error) => return Err(error),
                }
                // A late completion is ambiguous delivery: stop and close stdin.
                if gate.tripped() {
                    break;
                }
            }
            Ok(())
        })?;
        (PipeInput::Direct(writer), worker)
    };
    set.workers.push(input_worker);
    let cancel = WorkerShutdown::from(&set.cancel);
    set.workers.push(Worker::start("arx-vm-error", move || {
        let mut pipe = File::from(stdio.error);
        let mut bytes = [0; 4096];
        while !cancel.is_cancelled() && read_pipe(&mut pipe, &mut bytes, &cancel)?.is_some() {}
        Ok(())
    })?);
    let _ = early_poison.take();
    Ok((reader, writer))
}

pub(super) fn read_pipe(
    pipe: &mut impl std::io::Read,
    bytes: &mut [u8],
    cancel: &WorkerShutdown,
) -> io::Result<Option<usize>> {
    match pipe.read(bytes) {
        Ok(0) => Ok(None),
        Ok(count) => Ok(Some(count)),
        Err(error) if cancel.is_cancelled() || error.kind() == io::ErrorKind::BrokenPipe => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}
