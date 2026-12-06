use super::{REAP_BUDGET, SessionController, SessionRefusal, TestVmLiveBackend, Work, bounded};
use anyhow::{Result, ensure};
use std::{
    future::Future,
    sync::{Arc, TryLockError},
    time::Duration,
};
use tokio::time::Instant;

const JOURNAL_RETRY: Duration = Duration::from_millis(5);

enum DrainStep {
    Settled,
    Pending,
    Contended,
}

impl<B: TestVmLiveBackend> SessionController<B> {
    /// Fence enrollment, submissions and TTL work without waiting for the
    /// journal. Work that already entered the journal remains tracked.
    pub(crate) fn close_admission(&self) {
        self.admission_closed.cancel();
    }

    /// Publish the shutdown cutoff before cancelling starts. The fence takes
    /// effect as soon as the caller obtains the future.
    pub(crate) fn close_within(
        self: &Arc<Self>,
        deadline: Instant,
    ) -> impl Future<Output = Result<()>> + '_ {
        self.shutdown_deadline.send_if_modified(|current| {
            if current.is_none_or(|prior| deadline < prior) {
                *current = Some(deadline);
                true
            } else {
                false
            }
        });
        self.close_admission();
        self.drain(deadline)
    }

    async fn drain(self: &Arc<Self>, deadline: Instant) -> Result<()> {
        loop {
            ensure!(Instant::now() < deadline, SessionRefusal::UncertainCustody);
            let settled = self.job_settled.notified();
            tokio::pin!(settled);
            settled.as_mut().enable();

            let mut turn = self.journal_job(move |controller| controller.drain_turn(deadline));
            let Some(result) = bounded(deadline, || &mut turn).await else {
                turn.abort();
                return Err(SessionRefusal::UncertainCustody.into());
            };
            match result?? {
                DrainStep::Settled => return Ok(()),
                DrainStep::Pending => {
                    ensure!(
                        bounded(deadline, || settled).await.is_some(),
                        SessionRefusal::UncertainCustody
                    );
                }
                DrainStep::Contended => {
                    tokio::time::sleep_until((Instant::now() + JOURNAL_RETRY).min(deadline)).await;
                }
            }
        }
    }

    fn drain_turn(self: &Arc<Self>, deadline: Instant) -> Result<DrainStep> {
        let mut state = match self.state.try_lock() {
            Ok(state) => state,
            Err(TryLockError::WouldBlock) => return Ok(DrainStep::Contended),
            Err(TryLockError::Poisoned(_)) => return Err(SessionRefusal::UncertainCustody.into()),
        };
        ensure!(Instant::now() < deadline, SessionRefusal::UncertainCustody);
        if state.live.is_empty() && state.jobs.is_empty() {
            // Stopped(None) serializes as {"Stopped":null}. JSON type
            // distinguishes that value from a missing variant.
            let outstanding: bool = state.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM test_live_vms
                 WHERE json_type(phase, '$.Stopped') IS NULL
                   AND json_type(phase, '$.Cleaned') IS NULL)",
                [],
                |row| row.get(0),
            )?;
            ensure!(!outstanding, SessionRefusal::UncertainCustody);
            return Ok(DrainStep::Settled);
        }
        let idle_boots: Vec<_> = state
            .live
            .values()
            .map(|live| live.link.identity)
            .filter(|boot| !state.jobs.contains_key(&boot.vm.vm_id))
            .collect();
        for boot in idle_boots {
            ensure!(Instant::now() < deadline, SessionRefusal::UncertainCustody);
            state.live.remove(&boot.vm.vm_id);
            let work = Work::Drain(boot);
            let job = self.register(&mut state, boot.vm, &work);
            self.spawn(job, work);
        }
        Ok(DrainStep::Pending)
    }

    /// An operation already in progress keeps its original future when the
    /// cutoff shortens. Only the wait changes, and grace yields time to reap.
    pub(super) async fn teardown_before<T, F: Future<Output = T>>(
        &self,
        by: Instant,
        reserve_reap: bool,
        run: impl FnOnce(Instant) -> F,
    ) -> Option<T> {
        let mut shutdown = self.shutdown_deadline.subscribe();
        let restrict = |published: Option<Instant>| {
            published.map_or(by, |deadline| {
                let reserve = if reserve_reap {
                    REAP_BUDGET.min(deadline.saturating_duration_since(Instant::now()) / 2)
                } else {
                    Duration::ZERO
                };
                by.min(deadline - reserve)
            })
        };
        let mut cutoff = restrict(*shutdown.borrow_and_update());
        if Instant::now() >= cutoff {
            return None;
        }
        let work = run(cutoff);
        tokio::pin!(work);
        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    changed.ok()?;
                    cutoff = cutoff.min(restrict(*shutdown.borrow_and_update()));
                    if Instant::now() >= cutoff {
                        return None;
                    }
                }
                result = bounded(cutoff, || &mut work) => return result,
            }
        }
    }
}
