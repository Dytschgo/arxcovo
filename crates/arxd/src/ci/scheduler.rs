//! Which job goes where, and when. A job is started at most once, on one
//! target, and nothing is ever moved to another target after it started.
use super::{
    config::{Pipeline, Resource},
    jobs::Report,
};
use crate::service::Shutdown;
use std::{
    collections::{BTreeSet, HashMap},
    time::Duration,
};
use tokio::{task::JoinSet, time::Instant};

pub(super) struct Finished {
    /// The target it was started on.
    pub(super) target: Option<usize>,
    pub(super) report: Report,
    /// Since the start of the pipeline.
    pub(super) started: Option<Duration>,
    pub(super) took: Duration,
}

impl Finished {
    fn skipped(reason: &'static str) -> Self {
        Self {
            target: None,
            report: Report::skipped(reason),
            started: None,
            took: Duration::ZERO,
        }
    }
}

enum State {
    Pending,
    Running,
    Finished(Finished),
}

struct Schedule<'a> {
    pipeline: &'a Pipeline,
    states: Vec<State>,
    /// Each does one job at a time.
    busy: BTreeSet<Resource>,
    /// Something of an earlier job may still be there. Never used again.
    held: BTreeSet<Resource>,
}

/// Run `execute(job, target)` for every job that can run. The results are in
/// the order of the pipeline's jobs.
pub(super) async fn schedule<F, W>(
    pipeline: &Pipeline,
    stop: &Shutdown,
    execute: F,
) -> Vec<Finished>
where
    F: Fn(usize, usize) -> W,
    W: Future<Output = Report> + Send + 'static,
{
    let epoch = Instant::now();
    let mut schedule = Schedule {
        pipeline,
        states: pipeline.jobs.iter().map(|_| State::Pending).collect(),
        busy: BTreeSet::new(),
        held: BTreeSet::new(),
    };
    let mut running = JoinSet::new();
    let mut started = HashMap::new();
    loop {
        let stopped = stop.is_cancelled();
        schedule.skip(stopped);
        while !stopped
            && running.len() < pipeline.max_parallel
            && let Some((job, target)) = schedule.startable()
        {
            schedule.states[job] = State::Running;
            schedule.busy.insert(pipeline.targets[target].resource());
            let task = running.spawn(execute(job, target));
            started.insert(task.id(), (job, target, epoch.elapsed()));
        }
        if running.is_empty() {
            break;
        }
        let ended = tokio::select! {
            ended = running.join_next_with_id() => ended,
            () = stop.cancelled(), if !stopped => None,
        };
        let (task, report) = match ended {
            Some(Ok((task, report))) => (task, report),
            // It panicked, at an unknown point.
            Some(Err(error)) => (error.id(), Report::unknown("internal")),
            None => continue,
        };
        if let Some((job, target, at)) = started.remove(&task) {
            schedule.finish(job, target, report, at, epoch.elapsed());
        }
    }
    schedule
        .states
        .into_iter()
        .map(|state| match state {
            State::Finished(finished) => finished,
            State::Pending | State::Running => Finished::skipped("internal"),
        })
        .collect()
}

impl Schedule<'_> {
    fn finish(&mut self, job: usize, target: usize, report: Report, at: Duration, now: Duration) {
        let resource = self.pipeline.targets[target].resource();
        self.busy.remove(&resource);
        if report.may_linger() {
            self.held.insert(resource);
        }
        self.states[job] = State::Finished(Finished {
            target: Some(target),
            report,
            started: Some(at),
            took: now.saturating_sub(at),
        });
    }

    fn satisfied(&self, job: usize) -> Option<bool> {
        match &self.states[job] {
            State::Finished(finished) => Some(finished.report.all_well()),
            State::Pending | State::Running => None,
        }
    }

    /// Finish every job that cannot run any more, with all that need it.
    fn skip(&mut self, stopped: bool) {
        // In the order of the stages, so that one pass is enough.
        let mut order: Vec<usize> = (0..self.states.len()).collect();
        order.sort_by_key(|job| self.pipeline.jobs[*job].stage);
        for index in order {
            if !matches!(self.states[index], State::Pending) {
                continue;
            }
            let job = &self.pipeline.jobs[index];
            let needs_failed = job
                .needs
                .iter()
                .any(|need| self.satisfied(*need) == Some(false));
            // A stop cancels every remaining job in the same pass. Earlier
            // cancellations in this pass aren't failed prerequisites.
            let reason = if stopped {
                "interrupted"
            } else if needs_failed {
                "dependency"
            } else if job.targets.iter().all(|target| {
                self.held
                    .contains(&self.pipeline.targets[*target].resource())
            }) {
                "target_unavailable"
            } else {
                continue;
            };
            self.states[index] = State::Finished(Finished::skipped(reason));
        }
    }

    /// The first job in the file's order that can start now, and the first of
    /// its targets that is free.
    fn startable(&self) -> Option<(usize, usize)> {
        (0..self.states.len()).find_map(|index| {
            let job = &self.pipeline.jobs[index];
            let ready = matches!(self.states[index], State::Pending)
                && job
                    .needs
                    .iter()
                    .all(|need| self.satisfied(*need) == Some(true));
            if !ready {
                return None;
            }
            let target = job.targets.iter().copied().find(|target| {
                let resource = self.pipeline.targets[*target].resource();
                !self.busy.contains(&resource) && !self.held.contains(&resource)
            })?;
            Some((index, target))
        })
    }
}
