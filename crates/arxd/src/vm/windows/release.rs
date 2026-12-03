//! Checked child teardown, stop retry classification, and writer-release verification.

use super::{Child, PathPin, Worker, WorkerRelease, WorkerSet, WorkersEnded};
use crate::vm::runtime::{StopDisposition, StopEvidence};
use std::{fs::File, io};

pub(super) struct ReleaseChild<'a> {
    pub(super) child: &'a mut Child,
    pub(super) workers: &'a mut WorkerSet,
    pub(super) workers_ended: &'a mut Option<WorkersEnded>,
    pub(super) guarded_poisoned: Option<&'a std::sync::atomic::AtomicBool>,
}

/// Latches guarded-stdin poison if a checked release future is dropped or
/// unwound mid-await before returning a disposition. Any subsequent retry on
/// that launch then sees poison and cannot report `CleanRelease`; if the owner
/// itself drops, `CheckedLaunchCore::drop` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
/// yields a non-clean, uncertain outcome.
pub(super) struct PoisonOnDroppedRelease<'a> {
    pub(super) guarded_poisoned: Option<&'a std::sync::atomic::AtomicBool>,
    pub(super) completed: bool,
}

impl Drop for PoisonOnDroppedRelease<'_> {
    fn drop(&mut self) {
        if !self.completed
            && let Some(flag) = self.guarded_poisoned
        {
            flag.store(true, std::sync::atomic::Ordering::Release);
        }
    }
}

/// Checked release path shared by `CheckedLaunchCore::release_evidence_held`
/// and every guarded-stdin owner (#523, #525, `stop_held`, native drain).
///
/// Whenever the guarded stdin worker has latched poison (before release,
/// during reap/worker-join, or during async writer verification), this path
/// refuses any clean release, stops stdio workers, forces checked termination
/// of any live owning Job (`ChargedQuarantine` if termination or custody
/// cannot be verified), and re-checks poison as the final synchronous step
/// after every `.await` immediately before returning (`DirtyRelease` or
/// `ChargedQuarantine`, never `CleanRelease`).
pub(super) async fn release_checked_child(
    target: ReleaseChild<'_>,
    mut guest_shutdown: bool,
    mut clean_process_exit: bool,
    deadline: tokio::time::Instant,
    reopen_writers: impl FnOnce() -> io::Result<HeldWriters> + Send + 'static,
    verify_release: impl FnOnce() -> bool + Send + 'static,
) -> (StopDisposition, Option<HeldWriters>) {
    let guarded_poisoned = target.guarded_poisoned;
    if guarded_poisoned.is_some() {
        target.workers.release = WorkerRelease::GuardedPending;
    }
    let mut drop_guard = PoisonOnDroppedRelease {
        guarded_poisoned,
        completed: false,
    };
    let is_poisoned =
        || guarded_poisoned.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire));
    if is_poisoned() {
        guest_shutdown = false;
        clean_process_exit = false;
        target.workers.stop();
        if !matches!(target.child.job.active(), Ok(0)) && target.child.job.terminate().is_err() {
            drop_guard.completed = true;
            return (StopDisposition::ChargedQuarantine, None);
        }
    }
    let mut observed = StopEvidence {
        guest_shutdown,
        clean_process_exit,
        ..StopEvidence::default()
    };
    observed.process_exited = target.child.reap(deadline).await.is_ok();
    observed.job_empty = matches!(target.child.job.active(), Ok(0));
    if target.workers_ended.is_none() {
        *target.workers_ended = target.workers.join_all(deadline).await.ok();
    }
    if let Some(ended) = *target.workers_ended {
        observed.workers_joined = true;
        observed.clean_process_exit &= !ended.failed;
    }
    if is_poisoned() {
        observed.guest_shutdown = false;
        observed.clean_process_exit = false;
        if !observed.job_empty {
            if target.child.job.terminate().is_err() {
                drop_guard.completed = true;
                return (StopDisposition::ChargedQuarantine, None);
            }
            observed.process_exited = target.child.reap(deadline).await.is_ok();
            observed.job_empty = matches!(target.child.job.active(), Ok(0));
        }
    }
    let (disposition, held) = finish_release_held_checked(
        observed,
        deadline,
        guarded_poisoned,
        reopen_writers,
        verify_release,
    )
    .await;
    // Final synchronous poison check after every `.await`: no CleanRelease can
    // ever be returned if poison latched during async writer verification.
    let result = if is_poisoned() {
        if !matches!(target.child.job.active(), Ok(0)) {
            target.workers.stop();
            let _ = target.child.job.terminate();
            (StopDisposition::ChargedQuarantine, None)
        } else if disposition == StopDisposition::CleanRelease {
            (StopDisposition::DirtyRelease, held)
        } else {
            (disposition, held)
        }
    } else {
        (disposition, held)
    };
    if guarded_poisoned.is_some() && result.0 != StopDisposition::ChargedQuarantine {
        target.workers.release = WorkerRelease::GuardedReleased;
    }
    drop_guard.completed = true;
    result
}

pub(super) type HeldWriters = (std::sync::Arc<[PathPin]>, Vec<File>);

/// Returns the shutdown observation for a stop retry and whether the retry
/// must terminate a Job that is no longer empty.
pub(super) fn demote_on_live_job(
    (guest_shutdown, clean_process_exit): (bool, bool),
    job_empty: bool,
) -> ((bool, bool), bool) {
    if job_empty {
        ((guest_shutdown, clean_process_exit), false)
    } else {
        ((guest_shutdown, false), true)
    }
}

/// A stop retry reuses the cached graceful observation only while the Job
/// stays empty. A survivor demotes it to a dirty exit, and the demotion is
/// cached before termination is attempted, so a failed terminate cannot
/// restore the clean result on a later retry. `None` keeps the charge.
pub(super) fn retry_shutdown_observation(
    cache: &mut Option<(bool, bool)>,
    job_empty: bool,
    terminate: impl FnOnce() -> io::Result<()>,
) -> Option<(bool, bool)> {
    let (observed, survivor) = demote_on_live_job((*cache)?, job_empty);
    *cache = Some(observed);
    if survivor && terminate().is_err() {
        return None;
    }
    Some(observed)
}

/// The worker owns custody and can only report evidence. The async caller
/// alone accepts it and decides release. A detached worker may finish I/O,
/// but a closed receiver suppresses any new callback or accepted proof.
pub(super) async fn finish_release<T: Send + 'static>(
    observed: StopEvidence,
    deadline: tokio::time::Instant,
    reopen: impl FnOnce() -> io::Result<T> + Send + 'static,
    verify_release: impl FnOnce() -> bool + Send + 'static,
) -> StopDisposition {
    finish_release_held(observed, deadline, reopen, verify_release)
        .await
        .0
}

pub(super) async fn finish_release_held<T: Send + 'static>(
    observed: StopEvidence,
    deadline: tokio::time::Instant,
    reopen: impl FnOnce() -> io::Result<T> + Send + 'static,
    verify_release: impl FnOnce() -> bool + Send + 'static,
) -> (StopDisposition, Option<T>) {
    finish_release_held_checked(observed, deadline, None, reopen, verify_release).await
}

pub(super) async fn finish_release_held_checked<T: Send + 'static>(
    mut observed: StopEvidence,
    deadline: tokio::time::Instant,
    guarded_poisoned: Option<&std::sync::atomic::AtomicBool>,
    reopen: impl FnOnce() -> io::Result<T> + Send + 'static,
    verify_release: impl FnOnce() -> bool + Send + 'static,
) -> (StopDisposition, Option<T>) {
    use tokio::time::{Instant, sleep_until};
    if !observed.ready_to_verify_release() || Instant::now() >= deadline {
        return (StopDisposition::ChargedQuarantine, None);
    }
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let Ok(worker) = Worker::start("arx-vm-release", move || {
        if tx.is_closed() {
            return Ok(());
        }
        let guard = reopen()?;
        let verified = !tx.is_closed() && verify_release();
        let _ = tx.send(verified.then_some(guard));
        Ok(())
    }) else {
        return (StopDisposition::ChargedQuarantine, None);
    };
    let verified = tokio::select! {
        biased;
        () = sleep_until(deadline) => {
            rx.close();
            worker.cancel_io();
            None
        }
        evidence = &mut rx => evidence.ok().flatten().filter(|_| Instant::now() < deadline),
    };
    observed.verify_release(|| verified.is_some());
    // Final synchronous poison check immediately before constructing any
    // `StopDisposition`: poison latched during async writer verification never
    // constructs `CleanRelease`.
    if guarded_poisoned.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire)) {
        observed.guest_shutdown = false;
        observed.clean_process_exit = false;
    }
    (observed.disposition(), verified)
}
