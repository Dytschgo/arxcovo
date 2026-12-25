//! One command in the VM, from its start until the next one replaces it.
use super::{
    guest::{Finished, Output, Tail},
    host::Refused,
};
use arx_guest::ScriptStatus;
use std::{
    sync::{Condvar, Mutex, PoisonError},
    time::{Duration, Instant},
};

pub(super) struct Run {
    pub id: String,
    started: Instant,
    /// Live output; the finished command keeps its own copy.
    streams: (Tail, Tail),
    /// What happens to a VM that has lost its agent.
    fate: &'static str,
    /// The error is why the VM ended before the command did.
    result: Mutex<Option<Result<Finished, String>>>,
    finished: Condvar,
}

#[derive(Debug)]
pub(super) struct Report {
    pub run_id: String,
    pub progress: Progress,
    pub stdout: Output,
    pub stderr: Output,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Progress {
    Running {
        elapsed: Duration,
    },
    Finished {
        status: ScriptStatus,
        exit_code: Option<u32>,
    },
}

impl Run {
    pub fn new_id() -> Result<String, Refused> {
        let mut id = [0; 8];
        getrandom::fill(&mut id).map_err(|_| Refused("no randomness for an ID".into()))?;
        Ok(hex::encode(id))
    }

    pub fn new(id: String, streams: (Tail, Tail), fate: &'static str) -> Self {
        Self {
            id,
            started: Instant::now(),
            streams,
            fate,
            result: Mutex::default(),
            finished: Condvar::new(),
        }
    }

    pub fn is_running(&self) -> bool {
        self.result
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
    }

    pub fn finish(&self, result: Result<Finished, String>) {
        *self.result.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
        self.finished.notify_all();
    }

    /// Wait up to `wait` for the end, then say how far the command is.
    pub fn report(&self, wait: Duration) -> Result<Report, Refused> {
        let result = self.result.lock().unwrap_or_else(PoisonError::into_inner);
        let (result, _) = self
            .finished
            .wait_timeout_while(result, wait, |result| result.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        let (progress, stdout, stderr) = match &*result {
            None => (
                Progress::Running {
                    elapsed: self.started.elapsed(),
                },
                self.streams.0.output(),
                self.streams.1.output(),
            ),
            Some(Ok(done)) => (
                Progress::Finished {
                    status: done.status,
                    exit_code: done.exit_code,
                },
                done.stdout.clone(),
                done.stderr.clone(),
            ),
            Some(Err(reason)) => {
                return Err(Refused(format!(
                    "the command did not finish and the VM is being {}: {reason}",
                    self.fate
                )));
            }
        };
        Ok(Report {
            run_id: self.id.clone(),
            progress,
            stdout,
            stderr,
        })
    }
}
